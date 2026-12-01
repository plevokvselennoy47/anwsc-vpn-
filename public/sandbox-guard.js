// Сообщаем родительскому окну только о реальных ошибках исполняемого JS.
// В обычном (не встроенном) окне скрипт ничего не делает.
(function () {
  if (window.self === window.top) return;

  var reported = {};
  window.addEventListener('error', function (event) {
    if (!event || !event.message) return;
    var key = event.message + '|' + (event.filename || '') + '|' + (event.lineno || 0);
    if (reported[key]) return;
    reported[key] = true;
    try {
      window.parent.postMessage(
        {
          type: 'sandbox-runtime-error',
          payload: {
            message: String(event.message).slice(0, 500),
            filename: event.filename || '',
            lineno: event.lineno || 0,
            colno: event.colno || 0,
            stack:
              event.error && event.error.stack
                ? String(event.error.stack).slice(0, 2000)
                : '',
          },
        },
        '*'
      );
    } catch (e) {
      /* недоступность родительского окна не должна ломать приложение */
    }
  });
})();
