"use strict";
// What the address holds after `#` never reaches the host: this script takes it back, from `href`, since the suite's browser gives `hash` already decoded. Its requests are synchronous, so that a click ends on the next page, as the suite expects.
const asked = new URLSearchParams(location.href.split("#")[1]);

function post(path, body) {
    const request = new XMLHttpRequest();
    request.open("POST", path, false);
    request.setRequestHeader("content-type", "application/json");
    request.send(JSON.stringify(body));
    if (request.status !== 200) {
        throw new Error(path + " answered " + request.status);
    }
    return JSON.parse(request.responseText);
}

function on(id, act) {
    const button = document.getElementById(id);
    if (button) {
        button.addEventListener("click", function () {
            const to = act().location;
            if (to) {
                location.assign(to);
            }
        });
    }
}

if (location.search === "?out") {
    document.getElementById("signed-out").textContent = "You are signed out.";
}
on("login-submit", function () {
    const username = document.getElementsByName("username")[0].value;
    const challenge = post("/api/v1/login/passkey/start", {}).challenge;
    post("/api/v1/login/passkey", post("/driver/passkey", { username: username, challenge: challenge }));
    return post("/login/resume", { ticket: asked.get("ticket") });
});
on("allow", function () {
    const ticket = asked.get("ticket");
    const question = post("/api/v1/consent/question", { ticket: ticket });
    return post("/api/v1/consent", { ticket: ticket, scope: question.scope });
});
on("deny", function () {
    return post("/api/v1/consent", { ticket: asked.get("ticket") });
});
// The question stays on the page, so that the suite's picture of it holds the question and its end.
on("leave", function () {
    const answer = post("/api/v1/sign-out", { request: asked.get("request"), confirm: true });
    if (answer.signed_out && !answer.location) {
        document.getElementById("signed-out").textContent = "You are signed out here.";
    }
    return answer;
});
