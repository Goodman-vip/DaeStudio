(() => {
  const root = document.currentScript?.closest?.(".daestudio-root") ||
    document.querySelector(".daestudio-root");
  if (!root) return;

  const themeKey = "daed_next_theme";
  const glassKey = "daestudio_glass_theme";

  try {
    const savedTheme = localStorage.getItem(themeKey);
    const savedGlass = localStorage.getItem(glassKey);
    if (savedTheme === "dark" || savedTheme === "light") {
      root.dataset.theme = savedTheme;
    } else if (!root.dataset.theme) {
      root.dataset.theme = "light";
    }
    root.dataset.glass = savedGlass === "on" ? "on" : "off";
  } catch {
    root.dataset.theme ||= "light";
    root.dataset.glass ||= "off";
  }

  function init() {
    const theme = root.querySelector("#btn-theme");
    const glass = root.querySelector("#btn-glass");

    function sync() {
      const isDark = root.dataset.theme === "dark";
      if (theme) {
        const label = theme.querySelector("span");
        if (label) label.textContent = isDark ? "浅色" : "深色";
        else theme.textContent = isDark ? "☀ 浅色" : "☾ 深色";
        theme.setAttribute("aria-pressed", String(isDark));
      }
      glass?.setAttribute("aria-pressed", String(root.dataset.glass === "on"));
    }

    function change(attribute, value, key) {
      root.dataset[attribute] = value;
      sync();
      try {
        localStorage.setItem(key, value);
      } catch {
        // 存储受限时仅在当前页面生效。
      }
    }

    if (theme && !theme.dataset.boundTheme) {
      theme.dataset.boundTheme = "1";
      theme.addEventListener("click", () => {
        change("theme", root.dataset.theme === "dark" ? "light" : "dark", themeKey);
      });
    }
    if (glass && !glass.dataset.boundGlass) {
      glass.dataset.boundGlass = "1";
      glass.addEventListener("click", () => {
        change("glass", root.dataset.glass === "on" ? "off" : "on", glassKey);
      });
    }
    sync();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init, { once: true });
  } else {
    init();
  }
})();
