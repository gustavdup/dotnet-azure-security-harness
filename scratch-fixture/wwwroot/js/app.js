// Scratch fixture for the CodeQL JavaScript proof (closed draft pull request, never merged).
(function () {
    "use strict";
    function greet(name) {
        var el = document.getElementById("greeting");
        if (el) {
            el.textContent = "Hello, " + String(name);
        }
    }
    greet("world");
})();
