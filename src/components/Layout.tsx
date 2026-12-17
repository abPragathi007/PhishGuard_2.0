import { Menu, X } from "lucide-react";
import { useState } from "react";
import { NavLink, Outlet, useNavigate } from "react-router-dom";

const navLinkClass = ({ isActive }: { isActive: boolean }) =>
  `py-1.5 text-sm font-medium border-b-2 transition-colors whitespace-nowrap shrink-0 ${
    isActive
      ? "border-gold text-white"
      : "border-transparent text-slate-300 hover:text-white"
  }`;

const NAV_ITEMS = [
  { to: "/", label: "Scanner", end: true },
  { to: "/batch", label: "Batch Check" },
  { to: "/lab", label: "Training Lab" },
  { to: "/history", label: "History" },
  { to: "/about", label: "Methodology" },
];

export default function Layout() {
  const [mobileOpen, setMobileOpen] = useState(false);
  const navigate = useNavigate();

  function handleTrySample() {
    setMobileOpen(false);
    navigate("/?sample=trap");
  }

  return (
    <div className="min-h-screen flex flex-col bg-canvas text-ink">
      <header className="bg-header text-white border-b border-brand">
        <div className="max-w-6xl mx-auto px-6 h-16 flex items-center justify-between gap-8">
          <NavLink
            to="/"
            end
            className="font-display text-lg font-bold tracking-tight text-white whitespace-nowrap shrink-0"
          >
            PhishGuard
          </NavLink>

          <nav
            aria-label="Primary navigation"
            className="hidden md:flex items-center gap-6"
          >
            {NAV_ITEMS.map((item) => (
              <NavLink
                key={item.to}
                to={item.to}
                end={item.end}
                className={navLinkClass}
              >
                {item.label}
              </NavLink>
            ))}
          </nav>

          <div className="flex items-center gap-3 shrink-0">
            <button
              type="button"
              onClick={handleTrySample}
              className="hidden sm:inline-flex items-center justify-center bg-white text-header text-sm font-semibold rounded-md px-4 py-2 hover:bg-brand-tint transition-colors whitespace-nowrap shrink-0"
            >
              Try Sample Link
            </button>
            <button
              type="button"
              onClick={() => setMobileOpen((prev) => !prev)}
              aria-expanded={mobileOpen}
              aria-label="Toggle navigation menu"
              className="md:hidden inline-flex items-center justify-center w-10 h-10 rounded-md border border-white/25 text-white hover:bg-white/10"
            >
              {mobileOpen ? <X size={18} /> : <Menu size={18} />}
            </button>
          </div>
        </div>

        {mobileOpen && (
          <nav
            aria-label="Mobile navigation"
            className="md:hidden border-t border-white/15 px-6 py-4 flex flex-col gap-3 bg-header"
          >
            {NAV_ITEMS.map((item) => (
              <NavLink
                key={item.to}
                to={item.to}
                end={item.end}
                onClick={() => setMobileOpen(false)}
                className={({ isActive }) =>
                  `py-2 text-sm font-medium ${
                    isActive ? "text-gold font-semibold" : "text-slate-300"
                  }`
                }
              >
                {item.label}
              </NavLink>
            ))}
            <button
              type="button"
              onClick={handleTrySample}
              className="mt-1 w-full bg-white text-header text-sm font-semibold rounded-md px-4 py-2.5 text-center"
            >
              Try Sample Link
            </button>
          </nav>
        )}
      </header>

      <main className="flex-1 max-w-6xl w-full mx-auto px-6 py-10">
        <Outlet />
      </main>

      <footer className="border-t border-border bg-surface text-sm text-muted">
        <div className="max-w-6xl mx-auto px-6 py-5 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <p>
            PhishGuard analyzes URL strings locally without fetching or opening any link.
          </p>
          <p>Automated lexical estimate only — never a guarantee of site safety.</p>
        </div>
      </footer>
    </div>
  );
}
