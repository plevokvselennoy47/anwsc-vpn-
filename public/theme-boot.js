// Применяем тему до загрузки React, чтобы не было «вспышки» светлого фона.
(function () {
  var STORAGE_KEY = 'anwsc-zpn.settings.v1';

  function storedDarkTheme() {
    try {
      var raw = window.localStorage.getItem(STORAGE_KEY);
      if (!raw) return true;
      var parsed = JSON.parse(raw);
      return typeof parsed.darkTheme === 'boolean' ? parsed.darkTheme : true;
    } catch (e) {
      return true;
    }
  }

  function applyThemeToDOM(theme) {
    document.documentElement.classList.remove('light', 'dark');
    document.documentElement.classList.add(theme);
    document.documentElement.setAttribute('data-theme', theme);
  }

  if (window.self !== window.top) {
    window.addEventListener('message', function (event) {
      // Принимаем тему только от родительского окна (превью/песочница).
      if (event.source !== window.parent) return;
      if (!event.data || typeof event.data.theme !== 'string') return;
      if (event.data.theme === 'light' || event.data.theme === 'dark') {
        applyThemeToDOM(event.data.theme);
      }
    });
    applyThemeToDOM('dark');
  } else {
    applyThemeToDOM(storedDarkTheme() ? 'dark' : 'light');
  }
})();
