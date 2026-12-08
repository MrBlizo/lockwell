import "./app.css";
import { mount } from "svelte";
import App from "./App.svelte";
import QuickAccess from "./lib/QuickAccess.svelte";

// The context menu would offer "Reload" etc.; Lockwell has its own actions.
window.addEventListener("contextmenu", (e) => {
  const t = e.target as HTMLElement;
  if (!t.closest("input, textarea")) e.preventDefault();
});

// The Quick Access window loads the same page with #quick.
const app = mount(location.hash === "#quick" ? QuickAccess : App, { target: document.getElementById("app")! });
export default app;
