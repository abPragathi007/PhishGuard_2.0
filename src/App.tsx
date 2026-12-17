import { Route, Routes } from "react-router-dom";
import Layout from "./components/Layout";
import About from "./pages/About";
import Batch from "./pages/Batch";
import History from "./pages/History";
import Home from "./pages/Home";
import Lab from "./pages/Lab";

export default function App() {
  return (
    <Routes>
      <Route element={<Layout />}>
        <Route path="/" element={<Home />} />
        <Route path="/batch" element={<Batch />} />
        <Route path="/lab" element={<Lab />} />
        <Route path="/history" element={<History />} />
        <Route path="/about" element={<About />} />
      </Route>
    </Routes>
  );
}
