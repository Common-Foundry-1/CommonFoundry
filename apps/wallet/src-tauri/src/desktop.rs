//! Desktop conveniences of the wallet window: system notifications, and the
//! file that carries the address book and private transaction notes. Those
//! live in the window's local storage, not in the wallet data, so they are
//! not in the encrypted backup; this file is how a user keeps or moves them.

use std::fs;
use std::io::Read;
use std::path::Path;

use cmfd_node::NodeClientError;

use crate::runtime::startup_error;

const NOTIFICATION_TITLE_MAX: usize = 80;
const NOTIFICATION_BODY_MAX: usize = 240;
/// The largest address book file read or written (a full book and notes fit well within).
pub(crate) const EXTRAS_FILE_MAX: u64 = 1_048_576;

/// A request the wallet cannot act on as given.
fn invalid(code: &'static str, message: &str) -> NodeClientError {
    NodeClientError {
        code,
        status: 400,
        retryable: false,
        message: message.to_owned(),
    }
}

/// Text without control characters, cut to `max` characters.
fn bounded(text: &str, max: usize) -> String {
    text.chars()
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .take(max)
        .collect::<String>()
        .trim()
        .to_owned()
}

#[tauri::command]
pub async fn show_wallet_notification(
    app: tauri::AppHandle,
    title: String,
    body: String,
) -> Result<(), NodeClientError> {
    use tauri_plugin_notification::NotificationExt;
    let title = bounded(&title, NOTIFICATION_TITLE_MAX);
    let body = bounded(&body, NOTIFICATION_BODY_MAX);
    if title.is_empty() {
        return Err(invalid(
            "notification_invalid",
            "A notification needs a title.",
        ));
    }
    tauri::async_runtime::spawn_blocking(move || {
        app.notification()
            .builder()
            .title(title)
            .body(body)
            .show()
            .map_err(|_| {
                startup_error(
                    "notification_failed",
                    "The system did not show the notification.",
                    true,
                )
            })
    })
    .await
    .map_err(|_| {
        startup_error(
            "notification_failed",
            "The system did not show the notification.",
            true,
        )
    })?
}

fn picker_failed() -> NodeClientError {
    startup_error(
        "extras_picker_failed",
        "The file picker could not open. Please try again.",
        true,
    )
}

fn path_invalid() -> NodeClientError {
    invalid(
        "extras_path_invalid",
        "Choose a file on a local or mounted drive.",
    )
}

fn too_large() -> NodeClientError {
    invalid(
        "extras_file_too_large",
        "That file is too large to be an address book export.",
    )
}

pub(crate) fn write_extras(path: &Path, contents: &str) -> Result<(), NodeClientError> {
    if contents.len() as u64 > EXTRAS_FILE_MAX {
        return Err(too_large());
    }
    fs::write(path, contents).map_err(|error| {
        startup_error(
            "extras_write_failed",
            format!("The file could not be saved: {error}"),
            true,
        )
    })
}

pub(crate) fn read_extras(path: &Path) -> Result<String, NodeClientError> {
    let read_failed = |error: std::io::Error| {
        startup_error(
            "extras_read_failed",
            format!("The file could not be read: {error}"),
            true,
        )
    };
    let file = fs::File::open(path).map_err(read_failed)?;
    if file.metadata().map_err(read_failed)?.len() > EXTRAS_FILE_MAX {
        return Err(too_large());
    }
    let mut bytes = Vec::new();
    file.take(EXTRAS_FILE_MAX + 1)
        .read_to_end(&mut bytes)
        .map_err(read_failed)?;
    if bytes.len() as u64 > EXTRAS_FILE_MAX {
        return Err(too_large());
    }
    String::from_utf8(bytes).map_err(|_| {
        invalid(
            "extras_not_text",
            "That file is not an address book export.",
        )
    })
}

#[tauri::command]
pub async fn export_wallet_extras(
    window: tauri::WebviewWindow,
    contents: String,
) -> Result<Option<String>, NodeClientError> {
    use tauri_plugin_dialog::DialogExt;
    if contents.len() as u64 > EXTRAS_FILE_MAX {
        return Err(too_large());
    }
    let dialog = window
        .dialog()
        .file()
        .set_parent(&window)
        .add_filter("Address book export", &["json"])
        .set_title("Export address book and notes")
        .set_file_name("cmfd-address-book.json");
    tauri::async_runtime::spawn_blocking(move || {
        let Some(file) = dialog.blocking_save_file() else {
            return Ok(None);
        };
        let path = file.into_path().map_err(|_| path_invalid())?;
        write_extras(&path, &contents)?;
        Ok(Some(path.display().to_string()))
    })
    .await
    .map_err(|_| picker_failed())?
}

#[tauri::command]
pub async fn import_wallet_extras(
    window: tauri::WebviewWindow,
) -> Result<Option<String>, NodeClientError> {
    use tauri_plugin_dialog::DialogExt;
    let dialog = window
        .dialog()
        .file()
        .set_parent(&window)
        .add_filter("Address book export", &["json"])
        .set_title("Import address book and notes");
    tauri::async_runtime::spawn_blocking(move || {
        let Some(file) = dialog.blocking_pick_file() else {
            return Ok(None);
        };
        let path = file.into_path().map_err(|_| path_invalid())?;
        read_extras(&path).map(Some)
    })
    .await
    .map_err(|_| picker_failed())?
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> std::path::PathBuf {
        let directory = std::env::temp_dir().join(format!(
            "cmfd-wallet-extras-test-{}-{name}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir_all(&directory).unwrap();
        directory
    }

    #[test]
    fn notification_text_is_bounded_and_has_no_control_characters() {
        assert_eq!(bounded("  Received\n5 CMFD\u{7}  ", 80), "Received 5 CMFD");
        assert_eq!(bounded(&"x".repeat(500), 80).chars().count(), 80);
    }

    #[test]
    fn extras_file_round_trips() {
        let directory = scratch("round-trip");
        let path = directory.join("book.json");
        write_extras(&path, "{\"format\":\"cmfd-wallet-extras\"}").unwrap();
        assert_eq!(
            read_extras(&path).unwrap(),
            "{\"format\":\"cmfd-wallet-extras\"}"
        );
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn oversized_or_binary_files_are_refused() {
        let directory = scratch("refused");
        let large = directory.join("large.json");
        fs::write(&large, vec![b'x'; EXTRAS_FILE_MAX as usize + 1]).unwrap();
        assert_eq!(
            read_extras(&large).unwrap_err().code,
            "extras_file_too_large"
        );
        let binary = directory.join("binary.json");
        fs::write(&binary, [0xff, 0xfe, 0x00]).unwrap();
        let error = read_extras(&binary).unwrap_err();
        assert_eq!((error.code, error.status), ("extras_not_text", 400));
        let too_much = "y".repeat(EXTRAS_FILE_MAX as usize + 1);
        assert_eq!(
            write_extras(&directory.join("out.json"), &too_much)
                .unwrap_err()
                .code,
            "extras_file_too_large"
        );
        fs::remove_dir_all(directory).unwrap();
    }
}
