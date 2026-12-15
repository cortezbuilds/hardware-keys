"use strict";

(() => {
  const register = document.getElementById("register");
  const login = document.getElementById("login");
  const status = document.getElementById("status");
  const credentialAPI = window.PublicKeyCredential;

  function report(state, message) {
    status.dataset.state = state;
    status.textContent = message;
  }

  async function post(path, body) {
    const response = await fetch(path, {
      method: "POST",
      mode: "same-origin",
      redirect: "error",
      cache: "no-store",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify(body),
    });
    if (!response.ok) throw new Error();
    return response.json();
  }

  function optionsFor(action, json) {
    const creating = action === "register";
    const options = creating
      ? credentialAPI.parseCreationOptionsFromJSON(json)
      : credentialAPI.parseRequestOptionsFromJSON(json);
    if (creating) {
      const selection = options.authenticatorSelection;
      if (options.rp.id !== "localhost" ||
          selection?.authenticatorAttachment !== "cross-platform" ||
          selection.residentKey !== "required" ||
          selection.userVerification !== "required") throw new Error();
    } else {
      if (options.rpId !== "localhost" || options.userVerification !== "required" ||
          options.allowCredentials?.length) throw new Error();
      // Ask the authenticator to find the account, even after deletion.
      delete options.allowCredentials;
    }
    options.hints = ["security-key"];
    return {publicKey: options};
  }

  async function run(action) {
    if (status.dataset.state === "pending") return;
    register.disabled = login.disabled = true;
    const creating = action === "register";
    report("pending", "Waiting for the USB security key. Follow the browser prompts.");
    try {
      const start = await post("/" + action + "/begin", {});
      const options = optionsFor(action, start.publicKey);
      const credential = creating
        ? await navigator.credentials.create(options)
        : await navigator.credentials.get(options);
      if (credential?.authenticatorAttachment !== "cross-platform" ||
          (creating && credential.getClientExtensionResults().credProps?.rk === false)) {
        throw new Error();
      }
      const result = await post("/" + action + "/finish", credential.toJSON());
      if (result.verified !== true || result.up !== true || result.uv !== true) {
        throw new Error();
      }
      const outcome = creating ? "Passkey registered." : "Signed in without a username.";
      report("verified", outcome + " User presence and user verification confirmed.");
    } catch (error) {
      if (error?.name === "NotAllowedError" || error?.name === "AbortError") {
        report("cancelled", "No result. The request was cancelled, timed out or unavailable.");
      } else {
        report("failed", "The local service could not verify this request. Check the lab setup.");
      }
    } finally {
      register.disabled = login.disabled = false;
    }
  }

  if (!window.isSecureContext || location.hostname !== "localhost" || window.top !== window ||
      !credentialAPI?.parseCreationOptionsFromJSON || !credentialAPI.parseRequestOptionsFromJSON ||
      !credentialAPI.prototype.toJSON || !navigator.credentials?.create || !navigator.credentials.get) {
    report("unsupported", "Open localhost in a browser with WebAuthn JSON support.");
    return;
  }
  register.addEventListener("click", () => run("register"));
  login.addEventListener("click", () => run("login"));
  register.disabled = login.disabled = false;
  report("ready", "Ready for a local WebAuthn test.");
})();
