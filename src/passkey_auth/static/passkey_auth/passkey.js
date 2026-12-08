/*
 * django-passkey-auth browser helper. No dependencies.
 *
 * Exposes window.PasskeyAuth with:
 *   isSupported()            -> boolean
 *   register({ name })       -> Promise<passkey>
 *   login({ next })          -> Promise<{ ok, redirect, user }>
 *   list()                   -> Promise<passkey[]>
 *   remove(id)               -> Promise<void>
 *   configure({ urls, csrfToken, csrfCookieName })
 *   bufferToBase64url(buffer), base64urlToBuffer(string)
 *
 * Endpoint URLs are read from data-* attributes on the <script> tag
 * (see templates/passkey_auth/script.html) and default to the /passkeys/ prefix.
 *
 * Elements with these attributes are wired up automatically:
 *   data-passkey-login            click to log in, then follow the redirect
 *   data-passkey-register         click to add a passkey, then reload
 *   data-passkey-name-input="sel" optional CSS selector for the passkey name input
 *   data-passkey-delete="<id>"    click to delete a passkey, then reload
 *   data-passkey-status           receives error and status messages
 */
(function (global) {
  "use strict";

  if (global.PasskeyAuth) {
    // Already loaded, for example by two included templates on one page.
    return;
  }

  var script = document.currentScript;
  var data = (script && script.dataset) || {};

  var config = {
    urls: {
      registrationBegin: data.registrationBeginUrl || "/passkeys/registration/begin/",
      registrationComplete: data.registrationCompleteUrl || "/passkeys/registration/complete/",
      authenticationBegin: data.authenticationBeginUrl || "/passkeys/authentication/begin/",
      authenticationComplete: data.authenticationCompleteUrl || "/passkeys/authentication/complete/",
      list: data.listUrl || "/passkeys/",
    },
    csrfToken: null,
    csrfCookieName: data.csrfCookieName || "csrftoken",
  };

  function PasskeyError(message, code, status) {
    var error = new Error(message);
    error.name = "PasskeyError";
    error.code = code || "error";
    error.status = status || 0;
    return error;
  }

  // base64url <-> ArrayBuffer ------------------------------------------------

  function bufferToBase64url(buffer) {
    var bytes = new Uint8Array(buffer);
    var binary = "";
    for (var i = 0; i < bytes.length; i++) {
      binary += String.fromCharCode(bytes[i]);
    }
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function base64urlToBuffer(value) {
    var base64 = value.replace(/-/g, "+").replace(/_/g, "/");
    var padded = base64 + "===".slice((base64.length + 3) % 4);
    var binary = atob(padded);
    var bytes = new Uint8Array(binary.length);
    for (var i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes.buffer;
  }

  // Options and credential conversion -----------------------------------------

  function descriptorsFromJSON(list) {
    return (list || []).map(function (descriptor) {
      var copy = Object.assign({}, descriptor);
      copy.id = base64urlToBuffer(descriptor.id);
      return copy;
    });
  }

  function creationOptionsFromJSON(options) {
    var publicKey = Object.assign({}, options);
    publicKey.challenge = base64urlToBuffer(options.challenge);
    publicKey.user = Object.assign({}, options.user, { id: base64urlToBuffer(options.user.id) });
    publicKey.excludeCredentials = descriptorsFromJSON(options.excludeCredentials);
    return publicKey;
  }

  function requestOptionsFromJSON(options) {
    var publicKey = Object.assign({}, options);
    publicKey.challenge = base64urlToBuffer(options.challenge);
    publicKey.allowCredentials = descriptorsFromJSON(options.allowCredentials);
    return publicKey;
  }

  function registrationToJSON(credential) {
    var response = credential.response;
    return {
      id: credential.id,
      rawId: bufferToBase64url(credential.rawId),
      type: credential.type,
      authenticatorAttachment: credential.authenticatorAttachment || null,
      clientExtensionResults: credential.getClientExtensionResults(),
      response: {
        clientDataJSON: bufferToBase64url(response.clientDataJSON),
        attestationObject: bufferToBase64url(response.attestationObject),
        transports: typeof response.getTransports === "function" ? response.getTransports() : [],
      },
    };
  }

  function authenticationToJSON(credential) {
    var response = credential.response;
    return {
      id: credential.id,
      rawId: bufferToBase64url(credential.rawId),
      type: credential.type,
      authenticatorAttachment: credential.authenticatorAttachment || null,
      clientExtensionResults: credential.getClientExtensionResults(),
      response: {
        clientDataJSON: bufferToBase64url(response.clientDataJSON),
        authenticatorData: bufferToBase64url(response.authenticatorData),
        signature: bufferToBase64url(response.signature),
        userHandle: response.userHandle ? bufferToBase64url(response.userHandle) : null,
      },
    };
  }

  // HTTP ------------------------------------------------------------------

  function readCookie(name) {
    var match = document.cookie.match(new RegExp("(?:^|; )" + name + "=([^;]*)"));
    return match ? decodeURIComponent(match[1]) : null;
  }

  function csrfToken() {
    if (config.csrfToken) {
      return config.csrfToken;
    }
    var input = document.querySelector("input[name=csrfmiddlewaretoken]");
    return input ? input.value : readCookie(config.csrfCookieName);
  }

  function request(url, method, body) {
    var headers = { Accept: "application/json", "X-Requested-With": "XMLHttpRequest" };
    var token = csrfToken();
    if (token) {
      headers["X-CSRFToken"] = token;
    }
    if (body !== undefined) {
      headers["Content-Type"] = "application/json";
    }
    return fetch(url, {
      method: method,
      credentials: "same-origin",
      headers: headers,
      body: body === undefined ? undefined : JSON.stringify(body),
    }).then(function (response) {
      if (response.status === 204) {
        return null;
      }
      return response.json().then(
        function (payload) {
          if (!response.ok) {
            throw PasskeyError(payload.error || "Request failed.", payload.code, response.status);
          }
          return payload;
        },
        function () {
          throw PasskeyError("Unexpected response from server.", "invalid_response", response.status);
        }
      );
    });
  }

  function browserError(error) {
    if (error && error.name === "NotAllowedError") {
      return PasskeyError("The request was cancelled or timed out.", "cancelled");
    }
    if (error && error.name === "InvalidStateError") {
      return PasskeyError("This device already has a passkey for your account.", "already_registered");
    }
    return error;
  }

  function requireSupport() {
    if (!isSupported()) {
      return Promise.reject(PasskeyError("This browser does not support passkeys.", "unsupported"));
    }
    return Promise.resolve();
  }

  // Public API --------------------------------------------------------------

  function isSupported() {
    return !!(global.PublicKeyCredential && global.navigator && global.navigator.credentials);
  }

  function register(options) {
    var name = (options && options.name) || "";
    return requireSupport()
      .then(function () {
        return request(config.urls.registrationBegin, "POST", {});
      })
      .then(function (creationOptions) {
        return navigator.credentials
          .create({ publicKey: creationOptionsFromJSON(creationOptions) })
          .catch(function (error) {
            throw browserError(error);
          });
      })
      .then(function (credential) {
        return request(config.urls.registrationComplete, "POST", {
          name: name,
          credential: registrationToJSON(credential),
        });
      })
      .then(function (payload) {
        return payload.passkey;
      });
  }

  function login(options) {
    var next = (options && options.next) || null;
    return requireSupport()
      .then(function () {
        return request(config.urls.authenticationBegin, "POST", {});
      })
      .then(function (requestOptions) {
        return navigator.credentials
          .get({ publicKey: requestOptionsFromJSON(requestOptions) })
          .catch(function (error) {
            throw browserError(error);
          });
      })
      .then(function (credential) {
        return request(config.urls.authenticationComplete, "POST", {
          next: next,
          credential: authenticationToJSON(credential),
        });
      });
  }

  function list() {
    return request(config.urls.list, "GET").then(function (payload) {
      return payload.passkeys;
    });
  }

  function remove(id) {
    var base = config.urls.list.replace(/\/?$/, "/");
    return request(base + encodeURIComponent(id) + "/", "DELETE");
  }

  function configure(options) {
    options = options || {};
    if (options.urls) {
      Object.assign(config.urls, options.urls);
    }
    if (options.csrfToken !== undefined) {
      config.csrfToken = options.csrfToken;
    }
    if (options.csrfCookieName) {
      config.csrfCookieName = options.csrfCookieName;
    }
    return config;
  }

  // Declarative bindings ------------------------------------------------------

  function showStatus(message) {
    var nodes = document.querySelectorAll("[data-passkey-status]");
    for (var i = 0; i < nodes.length; i++) {
      nodes[i].textContent = message;
    }
  }

  function onClick(event) {
    var target = event.target.closest(
      "[data-passkey-login], [data-passkey-register], [data-passkey-delete]"
    );
    if (!target) {
      return;
    }
    event.preventDefault();
    showStatus("");

    var action;
    if (target.hasAttribute("data-passkey-login")) {
      var next = target.getAttribute("data-passkey-next") || null;
      action = login({ next: next }).then(function (result) {
        global.location.assign(result.redirect);
      });
    } else if (target.hasAttribute("data-passkey-register")) {
      var selector = target.getAttribute("data-passkey-name-input");
      var input = selector ? document.querySelector(selector) : null;
      action = register({ name: input ? input.value : "" }).then(function () {
        global.location.reload();
      });
    } else {
      if (!global.confirm("Remove this passkey?")) {
        return;
      }
      action = remove(target.getAttribute("data-passkey-delete")).then(function () {
        global.location.reload();
      });
    }

    target.disabled = true;
    action.catch(function (error) {
      target.disabled = false;
      showStatus(error.message || "Something went wrong.");
    });
  }

  document.addEventListener("click", onClick);

  global.PasskeyAuth = {
    isSupported: isSupported,
    register: register,
    login: login,
    list: list,
    remove: remove,
    configure: configure,
    bufferToBase64url: bufferToBase64url,
    base64urlToBuffer: base64urlToBuffer,
    PasskeyError: PasskeyError,
  };
})(window);
