// Live GPU catalog for /rent/: reads the public catalog JSON that Common Foundry's directory server publishes and
// draws one card per listed machine. No wallet, no keys, nothing private: the file holds only what hosts sign.
(function () {
  "use strict";
  var CATALOG_URL = "https://sg-rpc.commonfoundry.ai/stats/marketplace.json";
  var REFRESH_MS = 60000;
  // Every listing carries a CMFD price, also on a machine that takes USDT only. Hosts then leave it at 20,000 CMFD an hour,
  // which the listing holds as 19999.99999998 (a little more with the fee on top). Nothing in the catalog marks such a
  // price, but no real one is near it.
  var NOT_A_PRICE = 19999.99999998;

  // Uptime, when the catalog carries it: its top-level `uptime` map holds each machine's counts by machine_id (seconds
  // up, down and not counted, over at most the last `uptime_window_days` days). A machine missing from the map, or an
  // older catalog without one, shows nothing. Same line and sort as the Hub.
  var RANK_SECONDS = 3600; // under an hour measured sorts after the machines with more, whatever its figure
  function count(value) { return typeof value === "number" && isFinite(value) && value >= 0; }
  function uptimeOf(host, data) {
    var map = data && data.uptime;
    if (!map || typeof map !== "object" || !Object.prototype.hasOwnProperty.call(map, host.machine_id)) return null;
    var e = map[host.machine_id];
    if (!e || !count(e.up_seconds) || !count(e.down_seconds) || !count(e.excluded_seconds)) return null;
    return { up: e.up_seconds, down: e.down_seconds, excluded: e.excluded_seconds, window: Number(data.uptime_window_days) || 30 };
  }
  // up / (up + down), rounded down to 0.1 (99.96 is 99.9); 100 only with no down time; null with nothing measured.
  function uptimePercent(u) {
    var measured = u.up + u.down;
    if (!measured) return null;
    return u.down === 0 ? 100 : Math.floor(u.up * 1000 / measured) / 10;
  }
  // "2 h 10 min", "25 min", "1 d 3 h", "under a minute".
  function duration(seconds) {
    var minutes = Math.floor(seconds / 60), hours = Math.floor(minutes / 60), days = Math.floor(hours / 24);
    if (days) return days + " d" + (hours % 24 ? " " + (hours % 24) + " h" : "");
    if (hours) return hours + " h" + (minutes % 60 ? " " + (minutes % 60) + " min" : "");
    return minutes ? minutes + " min" : "under a minute";
  }
  // The record covers the whole window, and at least nine tenths of it was measured (the rest is time not counted).
  function coversWindow(u) {
    return u.up + u.down + u.excluded >= u.window * 86400 && (u.up + u.down) * 10 >= u.window * 86400 * 9;
  }
  // "Uptime 99.9% · 1 d 15 h measured" until the record covers the window, then "Uptime 99.9% (last 30 days)".
  function uptimeText(u) {
    var p = uptimePercent(u);
    if (p === null) return "Uptime: measuring";
    var shown = p === 100 ? "100" : p.toFixed(1);
    return coversWindow(u) ? "Uptime " + shown + "% (last " + u.window + " days)" :
      "Uptime " + shown + "% · " + duration(u.up + u.down) + " measured";
  }
  function uptimePill(host, data) {
    var u = uptimeOf(host, data);
    return u ? { text: uptimeText(u), title: null } : null;
  }
  // "Highest uptime": machines measured for an hour or more by their figure, the longer record first on equal figures
  // (in whole hours, so machines that read the same go by price);
  // then machines measured for less; then ones without a figure; the price order breaks ties.
  // "Lowest price": the catalog's order is by CMFD price, which a machine that takes USDT only still carries but nobody
  // can pay. Those machines come after the ones with a CMFD price, by USDT price; with "USDT" chosen, all go by USDT price.
  // A price the catalog does not give comes last.
  function byPrice(hosts, pay) {
    return hosts.map(function (host, i) {
      var byUsdt = pay === "usdt" || !takesCmfd(host), usdt = byUsdt ? usdtPerHour(host) : null;
      return { host: host, i: i, group: priceUnknown(host) ? 2 : !byUsdt ? 0 : usdt !== null ? 1 : 2, usdt: usdt || 0 };
    }).sort(function (a, b) {
      return (a.group - b.group) || (a.usdt - b.usdt) || a.i - b.i;
    }).map(function (x) { return x.host; });
  }
  function sortHosts(hosts, mode, data, pay) {
    hosts = byPrice(hosts, pay);
    if (mode !== "uptime") return hosts;
    function measured(u) { return u.up + u.down; }
    function hoursShown(u) { return coversWindow(u) ? u.window * 24 : Math.floor(measured(u) / 3600); }
    function group(u) { return !u ? 2 : measured(u) >= RANK_SECONDS ? 0 : 1; }
    return hosts.map(function (host, i) { return { host: host, i: i, u: uptimeOf(host, data) }; }).sort(function (a, b) {
      var ga = group(a.u), gb = group(b.u);
      if (ga !== gb) return ga - gb;
      var d = ga === 0 ? (uptimePercent(b.u) - uptimePercent(a.u)) || (hoursShown(b.u) - hoursShown(a.u)) : 0;
      return d || a.i - b.i;
    }).map(function (x) { return x.host; });
  }
  if (typeof module === "object" && module.exports) {
    module.exports = { uptimeOf: uptimeOf, uptimeText: uptimeText, uptimePill: uptimePill, sortHosts: sortHosts, network: network, usdtPrice: usdtPrice, priceUnknown: priceUnknown };
    return;
  }

  var cards = document.getElementById("cards");
  var empty = document.getElementById("empty");
  var status = document.getElementById("status");
  var payFilter = document.getElementById("pay-filter");
  var sortControl = document.getElementById("sort-control");
  var uptimeNote = document.getElementById("uptime-note");
  var pay = "any";
  var sort = "price";
  var last = null;

  function text(tag, className, value) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (value !== undefined && value !== null) node.textContent = String(value);
    return node;
  }
  function spec(dl, label, value, note) {
    var wrap = document.createElement("div");
    wrap.appendChild(text("dt", null, label));
    var dd = text("dd", null, value);
    if (note) dd.appendChild(text("small", null, note));
    wrap.appendChild(dd);
    dl.appendChild(wrap);
    return wrap;
  }
  // Memory as GPU clouds list it: the nearest whole GB (a 16 GB card reports 15.92 GiB usable).
  function gib(mib) { var v = mib / 1024; return (v >= 4 ? String(Math.round(v)) : v.toFixed(1)) + " GB"; }
  // System RAM as GPU clouds list it: the MiB the machine reports, over 1,000, to the nearest whole GB.
  function ramGb(mib) { return Math.round(mib / 1000) + " GB"; }
  function hours(seconds) {
    var h = Math.round(Number(seconds) / 3600);
    return h >= 24 && h % 24 === 0 ? (h / 24) + (h === 24 ? " day" : " days") : h + " h";
  }
  function price(host) {
    var cmfd = Number(host.price_cmfd_per_hour);
    return (cmfd >= 10 ? cmfd.toFixed(1) : cmfd.toFixed(2)) + " CMFD";
  }
  // What a machine accepts, when the catalog says so (an older catalog file has no "payments": then only the CMFD
  // price is shown, as before). USDT is on BNB Chain and priced per GPU per hour; the card shows the whole machine.
  function takesCmfd(host) { return !host.payments || host.payments.cmfd !== false; }
  // While it is not known what a machine accepts, a CMFD price that only fills the field is not shown.
  function priceUnknown(host) { return !host.payments && Number(host.price_cmfd_per_hour) >= NOT_A_PRICE; }
  function usdtPerHour(host) {
    var terms = host.payments && host.payments.usdt && host.payments.usdt["bnb-chain"];
    var micro = terms ? Number(terms.micro_usdt_per_gpu_hour) : 0;
    return micro > 0 ? micro * ((host.gpus && host.gpus.length) || 1) / 1e6 : null;
  }
  // The speeds our own tester measured during the machine's last passed test, and how long ago that was. The host's own
  // figures are not shown. The tester counts a download in whole steps, so its number is the least the machine reached.
  function network(host, data) {
    if (host.verification === "not_tested") return { text: "Not measured yet", note: null };
    var down = host.measured_download_mbps, up = host.measured_upload_mbps;
    if (host.verification !== "passed" || !(count(down) && down > 0 && count(up) && up > 0)) return { text: "Speed not available right now", note: null };
    var height = Number(host.measured_height), age = height > 0 ? measuredAgo(Number(data && data.checked_height) - height) : "";
    return { text: "At least " + down + " ↓ / " + up + " ↑ Mbit/s", note: "Measured by our tester" + age };
  }
  // The chain adds about one block a minute.
  function measuredAgo(blocks) {
    if (!(blocks >= 0)) return "";
    if (blocks < 60) return " less than an hour ago";
    var hours = Math.round(blocks / 60), days = Math.round(blocks / 1440);
    if (hours < 24) return " about " + hours + (hours === 1 ? " hour ago" : " hours ago");
    return " about " + days + (days === 1 ? " day ago" : " days ago");
  }
  function takesUsdt(host) { return !!(host.payments && host.payments.usdt && host.payments.usdt["bnb-chain"]); }
  // What the host charges for storage and bandwidth in USDT beside the GPU price, for the whole rental. A machine without
  // these numbers includes both.
  function usdtExtras(host) {
    var terms = takesUsdt(host) && host.payments.usdt["bnb-chain"];
    if (!terms || terms.storage_micro_usdt_per_gib_month === undefined) return null;
    return { storage: Number(terms.storage_micro_usdt_per_gib_month), upload: Number(terms.upload_micro_usdt_per_tb), download: Number(terms.download_micro_usdt_per_tb) };
  }
  function extraPrice(micro, per) { return micro ? usdtPrice(micro / 1e6) + " " + per : "Included"; }
  // The exact price, with at least two decimals.
  function usdtPrice(value) { return value.toFixed(6).replace(/0{1,4}$/, "") + " USDT"; }
  function accepted(host) { return pay === "any" || (pay === "cmfd" ? takesCmfd(host) : takesUsdt(host)); }
  var VERIFICATION = {
    passed: ["ok", "Tested"],
    not_tested: ["idle", "Not tested yet"],
    failed: ["no", "Failed its last test"],
    different_hardware: ["no", "Hardware changed since test"]
  };

  function card(host, data) {
    var li = text("li", "card");
    var gpu = host.gpus && host.gpus[0];
    var top = text("div", "card-top");
    var title = text("h3", "gpu", gpu ? gpu.model.replace(/^NVIDIA /, "") : "GPU");
    var sub = [];
    if (gpu) sub.push(gib(gpu.vram_mib) + " VRAM");
    if (host.gpus && host.gpus.length > 1) sub.push(host.gpus.length + " GPUs");
    if (gpu && gpu.pcie) sub.push("PCIe " + gpu.pcie.generation + ".0 x" + gpu.pcie.width);
    title.appendChild(text("small", null, sub.join(" · ")));
    top.appendChild(title);
    var p = text("div", "price");
    var usdt = usdtPerHour(host);
    if (priceUnknown(host)) {
      p.appendChild(text("small", null, "Price not available right now"));
    } else if (takesCmfd(host)) {
      p.appendChild(text("b", null, price(host)));
      p.appendChild(text("small", null, "per hour"));
      if (host.price_usd_per_hour !== undefined) p.appendChild(text("span", "usd", "≈ $" + Number(host.price_usd_per_hour).toFixed(2)));
    }
    if (takesUsdt(host)) {
      p.appendChild(text("b", takesCmfd(host) ? "or" : null, usdt === null ? "USDT" : usdtPrice(usdt)));
      p.appendChild(text("small", null, usdt === null ? "price shown in the Hub" : "per hour"));
    }
    top.appendChild(p);
    li.appendChild(top);

    var dl = text("dl", "specs");
    var cpu = host.cpu_cores + " cores" + (host.cpu_threads ? " / " + host.cpu_threads + " threads" : "");
    if (host.cpu_model) spec(dl, "CPU", host.cpu_model.replace(/ with Radeon Graphics$/, "") + " · " + cpu);
    else spec(dl, "CPU", cpu);
    spec(dl, "RAM", ramGb(host.ram_mib));
    spec(dl, "Disk", host.disk_gib + " GiB");
    spec(dl, "Driver", host.driver_version + " · CUDA " + host.cuda_version);
    var speed = network(host, data);
    spec(dl, "Network", speed.text, speed.note).className = "wide";
    spec(dl, "Max rental", hours(host.max_rental_seconds));
    var extras = usdtExtras(host);
    if (extras) {
      spec(dl, "Storage price", extraPrice(extras.storage, "per GiB per month"));
      spec(dl, "Upload price", extraPrice(extras.upload, "per TB"));
      spec(dl, "Download price", extraPrice(extras.download, "per TB"));
    }
    li.appendChild(dl);

    var foot = text("div", "card-foot");
    var v = VERIFICATION[host.verification] || ["idle", host.verification];
    foot.appendChild(text("span", "pill " + v[0], v[1]));
    if (host.payments) foot.appendChild(text("span", "pill pay", takesCmfd(host) && takesUsdt(host) ? "CMFD or USDT" : takesUsdt(host) ? "USDT only" : takesCmfd(host) ? "CMFD only" : "Not taking rentals"));
    var up = uptimePill(host, data);
    if (up) {
      var upNode = text("span", "pill idle", up.text);
      if (up.title) upNode.title = up.title;
      foot.appendChild(upNode);
    }
    var included = priceUnknown(host) ? "" : !takesCmfd(host) && usdt !== null ? (extras ? "" : " · disk and traffic included") :
      host.traffic_price_per_gb_atoms === "0" && !(extras && (extras.upload || extras.download)) ? " · no traffic charge" : "";
    foot.appendChild(text("span", null, (host.region || "") + included));
    li.appendChild(foot);
    return li;
  }

  function render(data) {
    last = data;
    var all = (data && data.hosts) || [];
    // The "Pay with" choice appears once the catalog says what machines accept.
    if (payFilter) payFilter.hidden = !all.some(function (host) { return !!host.payments; });
    // The sort choice and the uptime line appear once the catalog carries uptime.
    var hasUptime = all.some(function (host) { return uptimeOf(host, data) !== null; });
    if (sortControl) sortControl.hidden = !hasUptime;
    if (uptimeNote) uptimeNote.hidden = !hasUptime;
    var hosts = sortHosts(all.filter(accepted), hasUptime ? sort : "price", data, pay);
    cards.textContent = "";
    hosts.forEach(function (host) { cards.appendChild(card(host, data)); });
    empty.hidden = hosts.length > 0;
    empty.textContent = all.length && !hosts.length ? "No listed machine takes " + (pay === "cmfd" ? "CMFD" : "USDT") + " right now." :
      "No GPUs are listed right now. The list updates by itself; check back soon.";
    var when = new Date(data.observed_unix * 1000);
    var age = Math.round((Date.now() - when.getTime()) / 60000);
    status.textContent = hosts.length + (hosts.length === 1 ? " machine" : " machines") + " · height " + data.checked_height +
      " · " + (age <= 1 ? "updated just now" : "updated " + age + " min ago");
    status.classList.toggle("stale", age > 10);
  }

  function load() {
    fetch(CATALOG_URL, { cache: "no-store" })
      .then(function (r) { if (!r.ok) throw new Error("HTTP " + r.status); return r.json(); })
      .then(render)
      .catch(function () {
        status.textContent = "The live list is not reachable right now; the renter app shows the same machines.";
        status.classList.add("stale");
        if (!cards.children.length) empty.hidden = false;
      });
  }
  if (payFilter) payFilter.addEventListener("click", function (event) {
    var choice = event.target && event.target.getAttribute && event.target.getAttribute("data-pay");
    if (!choice) return;
    pay = choice;
    Array.prototype.forEach.call(payFilter.querySelectorAll("[data-pay]"), function (b) { b.setAttribute("aria-pressed", String(b.getAttribute("data-pay") === pay)); });
    if (last) render(last);
  });
  if (sortControl) sortControl.addEventListener("click", function (event) {
    var choice = event.target && event.target.getAttribute && event.target.getAttribute("data-sort");
    if (!choice) return;
    sort = choice;
    Array.prototype.forEach.call(sortControl.querySelectorAll("[data-sort]"), function (b) { b.setAttribute("aria-pressed", String(b.getAttribute("data-sort") === sort)); });
    if (last) render(last);
  });
  load();
  setInterval(load, REFRESH_MS);
})();
