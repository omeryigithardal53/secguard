// Scanner false-positive case: risky names only appear in inert strings/comments.
const note = "innerHTML, eval, shell=True, password=example";
console.log(note);
