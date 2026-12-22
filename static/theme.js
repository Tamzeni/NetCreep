// Loaded before the page draws, so a chosen theme never flashes the other one first.
const saved = localStorage.getItem("theme");
if (saved) document.documentElement.dataset.theme = saved;
