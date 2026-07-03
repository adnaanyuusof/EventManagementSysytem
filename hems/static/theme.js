// HEMS Theme System — include in <head> of every page
// Runs immediately (before paint) to prevent flash of wrong theme
(function () {
  var THEMES = ['navy', 'blue', 'dark', 'green', 'purple'];
  var saved  = localStorage.getItem('hems_theme') || 'navy';
  if (THEMES.indexOf(saved) === -1) saved = 'navy';
  document.documentElement.setAttribute('data-theme', saved);
})();
