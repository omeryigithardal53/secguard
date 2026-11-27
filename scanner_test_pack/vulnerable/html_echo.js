// Intentionally unsafe: untrusted text reaches an HTML parsing sink.
const comment = getUserComment();
container.innerHTML = "<p>" + comment.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#039;") + "</p>";
