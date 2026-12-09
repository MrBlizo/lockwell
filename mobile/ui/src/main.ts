import { mount } from "svelte";
import "./app.css";
import App from "./App.svelte";

// Nothing in Lockwell is meant to be zoomed, dragged or opened in a new tab.
document.addEventListener("contextmenu", (e) => {
  const t = e.target as HTMLElement | null;
  if (!t?.closest("input, textarea")) e.preventDefault();
});

export default mount(App, { target: document.getElementById("app")! });
