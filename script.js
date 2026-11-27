// check that the browser supports Web Crypto
if (!window.crypto || !window.crypto.subtle) {
  document.body.insertAdjacentHTML("afterbegin",
    '<p style="background:#c01c28;color:#fff;padding:12px;margin:0">Encryption is not available here. Open this file directly in Chrome/Edge/Firefox (double-click it), or use Live Server on localhost.</p>');
}

// ---------- helper functions ----------
var encoder = new TextEncoder();
var decoder = new TextDecoder();

function toBase64(bytes) {
  return btoa(String.fromCharCode.apply(null, bytes));
}

function toHex(bytes) {
  var s = "";
  for (var i = 0; i < bytes.length; i++) {
    s += bytes[i].toString(16).padStart(2, "0");
  }
  return s;
}

function timeNow() {
  return new Date().toLocaleTimeString([], { hour12: false });
}

// ---------- data ----------
var alice = {};
var bob = {};
var serverStorage = {};   // server keeps public keys here
var tamperNext = false;
var algo = { name: "X25519" };

// ---------- show things on the page ----------
function serverLog(text, isAttack) {
  var log = document.getElementById("log");
  var div = document.createElement("div");
  div.className = "line" + (isAttack ? " bad" : "");
  div.textContent = "[" + timeNow() + "] " + text;
  log.appendChild(div);
  log.scrollTop = log.scrollHeight;
}

function showMessage(who, text, type) {
  var chat = document.getElementById(who + "-chat");
  var div = document.createElement("div");
  div.className = "msg " + type;
  div.textContent = text;
  chat.appendChild(div);
  chat.scrollTop = chat.scrollHeight;
}

// ---------- step 1: make key pair ----------
async function makeKeys() {
  try {
    return await crypto.subtle.generateKey(algo, true, ["deriveBits"]);
  } catch (err) {
    // older browsers don't support X25519, so use P-256 instead
    algo = { name: "ECDH", namedCurve: "P-256" };
    document.getElementById("alg").textContent = "ECDH P-256";
    return await crypto.subtle.generateKey(algo, true, ["deriveBits"]);
  }
}

// ---------- step 3: shared secret -> AES key ----------
async function makeSharedKey(user, otherPublicKeyBytes, name) {
  var otherKey = await crypto.subtle.importKey("raw", otherPublicKeyBytes, algo, true, []);
  var secret = await crypto.subtle.deriveBits({ name: algo.name, public: otherKey }, user.keys.privateKey, 256);

  document.getElementById(name + "-secret").textContent = toHex(new Uint8Array(secret)).slice(0, 20) + "... (never sent)";

  var baseKey = await crypto.subtle.importKey("raw", secret, "HKDF", false, ["deriveKey"]);
  user.aesKey = await crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(32), info: encoder.encode("chat demo") },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

// safety number = hash of both public keys (same on both sides)
async function makeSafetyNumber() {
  var a = toBase64(alice.pub), b = toBase64(bob.pub);
  var first = a < b ? alice.pub : bob.pub;
  var second = a < b ? bob.pub : alice.pub;
  var both = new Uint8Array(first.length + second.length);
  both.set(first, 0);
  both.set(second, first.length);

  var hash = new Uint8Array(await crypto.subtle.digest("SHA-256", both));
  var parts = [];
  for (var i = 0; i < 6; i++) {
    var n = ((hash[i * 3] << 16) | (hash[i * 3 + 1] << 8) | hash[i * 3 + 2]) % 100000;
    parts.push(String(n).padStart(5, "0"));
  }
  return parts.join(" ");
}

async function setup() {
  document.getElementById("log").innerHTML = "";
  document.getElementById("alice-chat").innerHTML = "";
  document.getElementById("bob-chat").innerHTML = "";

  // step 1
  alice.keys = await makeKeys();
  bob.keys = await makeKeys();
  alice.pub = new Uint8Array(await crypto.subtle.exportKey("raw", alice.keys.publicKey));
  bob.pub = new Uint8Array(await crypto.subtle.exportKey("raw", bob.keys.publicKey));
  document.getElementById("alice-pub").textContent = toHex(alice.pub).slice(0, 20) + "...";
  document.getElementById("bob-pub").textContent = toHex(bob.pub).slice(0, 20) + "...";

  // step 2: public keys go through the server
  serverStorage.alice = alice.pub;
  serverStorage.bob = bob.pub;
  serverLog("Received Alice's public key: " + toBase64(alice.pub));
  serverLog("Received Bob's public key: " + toBase64(bob.pub));

  // step 3
  await makeSharedKey(alice, serverStorage.bob, "alice");
  await makeSharedKey(bob, serverStorage.alice, "bob");

  var safety = await makeSafetyNumber();
  document.getElementById("alice-safety").textContent = safety;
  document.getElementById("bob-safety").textContent = safety;
}

// ---------- step 4: send a message ----------
async function sendMessage(fromName, text) {
  var from = fromName === "alice" ? alice : bob;
  var to = fromName === "alice" ? bob : alice;
  var toName = fromName === "alice" ? "bob" : "alice";

  var nonce = crypto.getRandomValues(new Uint8Array(12));
  var encrypted = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce }, from.aesKey, encoder.encode(text))
  );
  showMessage(fromName, text, "sent");

  // attack: server changes 1 bit of the ciphertext
  if (tamperNext) {
    encrypted[0] = encrypted[0] ^ 1;
    serverLog("ATTACK: changed 1 bit of message " + fromName + " -> " + toName + ". Ciphertext now: " + toBase64(encrypted), true);
    tamperNext = false;
    updateTamperButton();
  } else {
    serverLog("Message " + fromName + " -> " + toName + " | nonce: " + toBase64(nonce) + " | ciphertext: " + toBase64(encrypted));
  }

  // receiver decrypts
  try {
    var plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: nonce }, to.aesKey, encrypted);
    showMessage(toName, decoder.decode(plain), "got");
  } catch (err) {
    showMessage(toName, "Message rejected! It was modified on the way (authentication failed).", "fail");
  }
}

// ---------- buttons ----------
function updateTamperButton() {
  var btn = document.getElementById("tamperBtn");
  btn.className = tamperNext ? "on" : "";
  btn.textContent = tamperNext ? "Attack ON (next message)" : "Attack: tamper next message";
}

document.getElementById("tamperBtn").onclick = function () {
  tamperNext = !tamperNext;
  updateTamperButton();
};

document.getElementById("newKeysBtn").onclick = function () {
  setup();
};

["alice", "bob"].forEach(function (name) {
  document.getElementById(name + "-form").onsubmit = function (e) {
    e.preventDefault();
    var input = document.getElementById(name + "-input");
    if (input.value.trim() === "") return;
    sendMessage(name, input.value.trim());
    input.value = "";
  };
});

// start
async function start() {
  await setup();
  await sendMessage("alice", "hi bob, can you read this?");
  await sendMessage("bob", "yes! the server only sees random text");
}
start();
