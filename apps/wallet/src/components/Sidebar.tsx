import {
  Activity,
  ArrowDownToLine,
  ArrowUpFromLine,
  Blocks,
  BookUser,
  LayoutDashboard,
  Pickaxe,
  Settings,
} from "lucide-react";
import mark from "../assets/common-foundry-mark-display.png";

export type ViewName = "overview" | "transactions" | "contacts" | "mining" | "network" | "settings";

interface SidebarProps {
  active: ViewName;
  onNavigate: (view: ViewName) => void;
  onSend: () => void;
  onReceive: () => void;
  networkName: string;
  networkPurpose: string;
}

const NAV_ITEMS = [
  { id: "overview" as const, label: "Overview", icon: LayoutDashboard },
  { id: "send" as const, label: "Send", icon: ArrowUpFromLine },
  { id: "receive" as const, label: "Receive", icon: ArrowDownToLine },
  { id: "transactions" as const, label: "Transactions", icon: Activity },
  { id: "contacts" as const, label: "Address book", icon: BookUser },
  { id: "mining" as const, label: "Mining", icon: Pickaxe },
  { id: "network" as const, label: "Network", icon: Blocks },
];

export function Sidebar({
  active,
  onNavigate,
  onSend,
  onReceive,
  networkName,
  networkPurpose,
}: SidebarProps) {
  const activate = (id: (typeof NAV_ITEMS)[number]["id"]) => {
    if (id === "send") onSend();
    else if (id === "receive") onReceive();
    else onNavigate(id);
  };

  return (
    <aside className="sidebar">
      <div className="brand-lockup">
        <img className="brand-mark" src={mark} alt="" />
        <div>
          <span className="brand-name">Common Foundry</span>
          <span className="brand-product">Wallet</span>
        </div>
      </div>

      <nav className="side-nav" aria-label="Wallet navigation">
        {NAV_ITEMS.map(({ id, label, icon: Icon }) => {
          const selected = id === active;
          return (
            <button
              className={`nav-item${selected ? " is-active" : ""}`}
              type="button"
              key={id}
              aria-current={selected ? "page" : undefined}
              onClick={() => activate(id)}
            >
              <Icon aria-hidden="true" size={18} strokeWidth={1.8} />
              <span>{label}</span>
            </button>
          );
        })}
      </nav>

      <button
        className={`sidebar-settings${active === "settings" ? " is-active" : ""}`}
        type="button"
        aria-current={active === "settings" ? "page" : undefined}
        onClick={() => onNavigate("settings")}
      >
        <Settings aria-hidden="true" size={17} />
        Settings
      </button>
      <div className="sidebar-network">
        <span className="network-dot" />
        <div>
          <strong>{networkName}</strong>
          <span>{networkPurpose}</span>
        </div>
      </div>
    </aside>
  );
}
