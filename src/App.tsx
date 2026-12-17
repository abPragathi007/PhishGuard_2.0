import { useEffect, useState } from "react";
import { Route, Routes, useLocation, useNavigate } from "react-router-dom";
import EntryGate, {
  hasCompletedEntry,
  REOPEN_ENTRY_EVENT,
} from "./components/EntryGate";
import Layout from "./components/Layout";
import About from "./pages/About";
import Batch from "./pages/Batch";
import Dashboard from "./pages/Dashboard";
import History from "./pages/History";
import Home from "./pages/Home";
import Lab from "./pages/Lab";
import Profile from "./pages/Profile";

export default function App() {
  const [entered, setEntered] = useState<boolean>(() => hasCompletedEntry());
  const navigate = useNavigate();
  const location = useLocation();

  useEffect(() => {
    const handleReopen = () => {
      setEntered(false);
    };
    window.addEventListener(REOPEN_ENTRY_EVENT, handleReopen);
    return () => {
      window.removeEventListener(REOPEN_ENTRY_EVENT, handleReopen);
    };
  }, []);

  if (!entered) {
    return (
      <EntryGate
        onEnter={(suggestedRoute) => {
          setEntered(true);
          if (
            suggestedRoute &&
            suggestedRoute !== "/" &&
            location.pathname === "/" &&
            !location.search
          ) {
            navigate(suggestedRoute);
          }
        }}
      />
    );
  }

  return (
    <Routes>
      <Route element={<Layout />}>
        <Route path="/" element={<Home />} />
        <Route path="/dashboard" element={<Dashboard />} />
        <Route path="/batch" element={<Batch />} />
        <Route path="/lab" element={<Lab />} />
        <Route path="/history" element={<History />} />
        <Route path="/profile" element={<Profile />} />
        <Route path="/about" element={<About />} />
      </Route>
    </Routes>
  );
}
