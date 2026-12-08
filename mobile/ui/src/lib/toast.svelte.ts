export const toast = $state({ text: "", bad: false });
let timer: ReturnType<typeof setTimeout> | undefined;

export function show(text: string, bad = false) {
  toast.text = text;
  toast.bad = bad;
  clearTimeout(timer);
  timer = setTimeout(() => (toast.text = ""), bad ? 5000 : 2400);
}
