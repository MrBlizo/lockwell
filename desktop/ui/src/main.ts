import "./app.css";
import { mount } from "svelte";
import App from "./App.svelte";

// The context menu would offer "Reload" etc.; Lockwell has its own actions.
window.addEventListener("contextmenu", (e) => {
  const t = e.target as HTMLElement;
  if (!t.closest("input, textarea")) e.preventDefault();
});

const app = mount(App, { target: document.getElementById("app")! });
export default app;
