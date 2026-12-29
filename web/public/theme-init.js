(function () {
  try {
    var mode = window.localStorage.getItem("ui_theme") || "auto"
    var dark =
      mode === "dark" ||
      (mode !== "light" &&
        window.matchMedia &&
        window.matchMedia("(prefers-color-scheme: dark)").matches)
    document.documentElement.classList.toggle("dark", dark)
    document.documentElement.style.colorScheme = dark ? "dark" : "light"
  } catch {}
})()
