// Passkey (WebAuthn) support for the Passkeys page and for approving,
// applying and rolling back protected plans. No frameworks. The server
// issues and checks every challenge; this file only moves data between the
// page, the server and navigator.credentials.
(function () {
  "use strict";

  function b64uToBuf(s) {
    s = s.replace(/-/g, "+").replace(/_/g, "/");
    while (s.length % 4) { s += "="; }
    var bin = atob(s), out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) { out[i] = bin.charCodeAt(i); }
    return out.buffer;
  }

  function bufToB64u(buf) {
    var bytes = new Uint8Array(buf), s = "";
    for (var i = 0; i < bytes.length; i++) { s += String.fromCharCode(bytes[i]); }
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function post(path, body, csrf) {
    return fetch(path, {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
      body: JSON.stringify(body)
    }).then(function (res) {
      return res.json().catch(function () { return {}; }).then(function (data) {
        if (!res.ok) { throw new Error(data.error || "The server refused the request."); }
        return data;
      });
    });
  }

  function requestOptions(o) {
    o.challenge = b64uToBuf(o.challenge);
    (o.allowCredentials || []).forEach(function (c) { c.id = b64uToBuf(c.id); });
    return o;
  }

  function creationOptions(o) {
    o.challenge = b64uToBuf(o.challenge);
    o.user.id = b64uToBuf(o.user.id);
    (o.excludeCredentials || []).forEach(function (c) { c.id = b64uToBuf(c.id); });
    return o;
  }

  function common(c) {
    return {
      id: c.id,
      rawId: bufToB64u(c.rawId),
      type: c.type,
      clientExtensionResults: c.getClientExtensionResults ? c.getClientExtensionResults() : {}
    };
  }

  function assertionJSON(c) {
    var r = c.response, out = common(c);
    out.response = {
      authenticatorData: bufToB64u(r.authenticatorData),
      clientDataJSON: bufToB64u(r.clientDataJSON),
      signature: bufToB64u(r.signature)
    };
    return out;
  }

  function attestationJSON(c) {
    var r = c.response, out = common(c);
    out.response = {
      attestationObject: bufToB64u(r.attestationObject),
      clientDataJSON: bufToB64u(r.clientDataJSON)
    };
    if (r.getTransports) { out.response.transports = r.getTransports(); }
    return out;
  }

  function supported() {
    if (window.PublicKeyCredential && navigator.credentials) { return true; }
    throw new Error("This page cannot use passkeys. Open Gatecrasher at http://localhost (not the 127.0.0.1 address) in a current browser.");
  }

  // assert asks the server for a challenge bound to what is being approved,
  // has the authenticator sign it, and resolves {challenge_id, assertion}.
  function assertFor(csrf, request) {
    supported();
    return post("/passkeys/assert/begin", request, csrf).then(function (begun) {
      return navigator.credentials.get({ publicKey: requestOptions(begun.options.publicKey) }).then(function (cred) {
        if (!cred) { throw new Error("No passkey was used."); }
        return { challenge_id: begun.challenge_id, assertion: assertionJSON(cred) };
      });
    });
  }

  function say(el, text, bad) {
    if (!el) { return; }
    el.textContent = text;
    el.classList.toggle("err-text", !!bad);
  }

  // Plan cards: "Approve / Apply / Roll back with passkey".
  Array.prototype.forEach.call(document.querySelectorAll("button[data-passkey]"), function (button) {
    button.addEventListener("click", function () {
      var form = button.form;
      if (!form.reportValidity()) { return; }
      var field = function (n) { return form.querySelector('[name="' + n + '"]'); };
      var status = document.getElementById("pk-status-" + button.getAttribute("data-plan"));
      if (!status) {
        status = document.createElement("p");
        status.className = "help passkey-status";
        status.setAttribute("role", "status");
        form.appendChild(status);
      }
      button.disabled = true;
      say(status, "Waiting for your device...");
      assertFor(field("csrf_token").value, {
        purpose: button.getAttribute("data-passkey"),
        plan_id: button.getAttribute("data-plan"),
        rendered_at: field("rendered_at").value
      }).then(function (res) {
        field("challenge_id").value = res.challenge_id;
        field("assertion").value = JSON.stringify(res.assertion);
        say(status, "Verified. Sending...");
        form.submit();
      }).catch(function (err) {
        button.disabled = false;
        say(status, err.name === "NotAllowedError" ? "Cancelled or timed out. Nothing was changed." : err.message, true);
      });
    });
  });

  // Passkeys page.
  var root = document.getElementById("passkey-root");
  if (!root) { return; }
  var csrf = root.getAttribute("data-csrf");
  var status = document.getElementById("pk-status");

  function fail(err) {
    say(status, err.name === "NotAllowedError" ? "Cancelled or timed out. Nothing was changed." : err.message, true);
  }

  var reg = document.getElementById("pk-register");
  if (reg) {
    reg.addEventListener("submit", function (ev) {
      ev.preventDefault();
      var submit = reg.querySelector("button[type=submit]");
      submit.disabled = true;
      say(status, "Waiting for your device...");
      var proof = root.getAttribute("data-first") === "1" ?
        Promise.resolve({}) : assertFor(csrf, { purpose: "add" });
      proof.then(function (p) {
        return post("/passkeys/register/begin", {
          code: reg.elements.code.value,
          label: reg.elements.label.value,
          challenge_id: p.challenge_id || "",
          assertion: p.assertion || null
        }, csrf);
      }).then(function (begun) {
        return navigator.credentials.create({ publicKey: creationOptions(begun.options.publicKey) }).then(function (cred) {
          if (!cred) { throw new Error("No passkey was created."); }
          return post("/passkeys/register/finish", { session_id: begun.session_id, credential: attestationJSON(cred) }, csrf);
        });
      }).then(function () {
        say(status, "Passkey registered.");
        window.location.reload();
      }).catch(function (err) {
        submit.disabled = false;
        fail(err);
      });
    });
  }

  Array.prototype.forEach.call(root.querySelectorAll("button[data-pk-delete]"), function (button) {
    button.addEventListener("click", function () {
      var id = button.getAttribute("data-pk-delete");
      if (!window.confirm("Remove the passkey “" + button.getAttribute("data-pk-label") + "”?")) { return; }
      button.disabled = true;
      say(status, "Waiting for your device...");
      assertFor(csrf, { purpose: "delete", cred_id: id }).then(function (p) {
        return post("/passkeys/delete", { cred_id: id, challenge_id: p.challenge_id, assertion: p.assertion }, csrf);
      }).then(function () {
        window.location.reload();
      }).catch(function (err) {
        button.disabled = false;
        fail(err);
      });
    });
  });
})();
