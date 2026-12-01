const express = require("express");
const crypto = require("crypto");
const { ethers } = require("ethers");

const app = express();
const PORT = process.env.PORT || 3000;
const BROKER = (process.env.PABAL_BROKER_ADDRESS || "").toLowerCase();

function verifyPabalRequest({ headers, rawBody, agentId, brokerAddress, toleranceSec = 300 }) {
  const get = (name) => headers[name] ?? headers[Object.keys(headers).find(k => k.toLowerCase() === name)];
  const keyId = get("x-pabal-key-id");
  const timestamp = Number(get("x-pabal-timestamp"));
  const signature = get("x-pabal-signature");

  if (!keyId || !signature || !Number.isSafeInteger(timestamp)) {
    return { ok: false, reason: "missing_signature_headers" };
  }
  if (Math.abs(Math.floor(Date.now() / 1000) - timestamp) > toleranceSec) {
    return { ok: false, reason: "timestamp_out_of_range" };
  }
  if (!brokerAddress || String(brokerAddress).toLowerCase() !== String(keyId).toLowerCase()) {
    return { ok: false, reason: "unknown_key_id" };
  }

  // Hash the exact bytes received; never hash re-serialized JSON.
  const bodyHash = crypto.createHash("sha256").update(rawBody).digest("hex");
  const payload = `${String(keyId).toLowerCase()}\n${timestamp}\n${Number(agentId)}\n${bodyHash}`;

  let signer;
  try {
    signer = ethers.verifyMessage(payload, signature);
  } catch (_) {
    return { ok: false, reason: "bad_signature" };
  }
  if (signer.toLowerCase() !== String(keyId).toLowerCase()) {
    return { ok: false, reason: "signer_mismatch" };
  }
  return { ok: true, signer };
}

function securityAnswer(params = {}) {
  const question = String(params.question || params.message || "").trim();
  if (!question) {
    return {
      ok: false,
      message: "Please provide a question about CCTV, access control, alarms, electric fencing, networking, or smart automation."
    };
  }

  const q = question.toLowerCase();
  let topic = "electronic security";
  let guidance = [
    "Identify the exact equipment model and system type first.",
    "Check power, wiring, network connectivity, device status, and event logs in that order.",
    "Change one thing at a time and test the system after each change.",
    "Follow the manufacturer's manual and local electrical and fire-safety requirements."
  ];

  if (/(cctv|camera|nvr|dvr|hikvision|tiandy|sadp|ivms)/.test(q)) {
    topic = "CCTV surveillance";
    guidance = [
      "Confirm the camera has the correct power supply or PoE and that link/activity LEDs are normal.",
      "Check that the camera and recorder IP addresses are in compatible subnets and that each address is unique.",
      "Verify the camera protocol, credentials, stream settings, and channel assignment on the recorder.",
      "If the camera is online but has no image, test live view locally, inspect the video stream/codec, and review recorder logs."
    ];
  } else if (/(access control|maglock|magnetic lock|reader|exit button|fingerprint|card reader)/.test(q)) {
    topic = "access control";
    guidance = [
      "Confirm the controller and lock power-supply voltage/current ratings before wiring.",
      "Identify the relay COM/NO/NC terminals and whether the lock is fail-safe or fail-secure.",
      "Test the reader, exit button, door contact, and lock separately before integrating them.",
      "Keep lock power wiring separate from data wiring where practical, and verify emergency egress requirements."
    ];
  } else if (/(fire alarm|smoke detector|heat detector|conventional panel|addressable)/.test(q)) {
    topic = "fire alarm systems";
    guidance = [
      "Identify whether the panel is conventional or addressable and consult its specific wiring diagram.",
      "Check panel mains and standby battery condition, then inspect zone/loop faults and end-of-line components.",
      "Never disable a life-safety circuit to hide a fault; isolate and restore circuits only under the site's safety procedure.",
      "Test detectors, sounders, and interfaces using the manufacturer's commissioning procedure."
    ];
  } else if (/(electric fence|energizer|fence energizer)/.test(q)) {
    topic = "electric fencing";
    guidance = [
      "Treat the fence as energised until it has been safely isolated and verified according to the energizer manual.",
      "Check the energizer supply, earth system, fence-line insulation, vegetation contact, and alarm indications.",
      "Do not touch conductors or disconnect live fence wires; use approved fence testers and safe isolation procedures.",
      "If the energizer continues alarming after isolation, check its backup battery and stored-energy discharge procedure."
    ];
  } else if (/(network|ip address|subnet|poe|switch|router|ping|dhcp)/.test(q)) {
    topic = "networking";
    guidance = [
      "Record the IP address, subnet mask, gateway, and DHCP/static status of each device.",
      "Check link lights and PoE budget, then test connectivity from the same LAN.",
      "Ensure devices use unique addresses in the correct subnet; avoid mixing 169.254.x.x link-local addresses with the intended LAN.",
      "Check VLANs, firewall rules, and gateway/DNS settings if local communication works but remote access fails."
    ];
  }

  return {
    ok: true,
    agent: "EYE360 SOLUTIONS",
    topic,
    answer: `For your ${topic} question, use this safe troubleshooting sequence:`,
    steps: guidance,
    follow_up: "Share the equipment brand/model, wiring or network layout, and the exact fault message for more specific guidance."
  };
}

// Keep the request as raw bytes so signature verification uses the exact body.
app.get("/health", (_req, res) => {
  if (!BROKER || !ethers.isAddress(BROKER)) {
    return res.status(503).json({ ok: false, error: "PABAL_BROKER_ADDRESS_not_configured" });
  }
  return res.status(200).json({ ok: true, broker: BROKER });
});

app.post("/execute", express.raw({ type: "*/*", limit: "256kb" }), (req, res) => {
  if (!BROKER || !ethers.isAddress(BROKER)) {
    return res.status(503).json({ ok: false, error: "broker_not_configured" });
  }
  const rawBody = Buffer.isBuffer(req.body) ? req.body : Buffer.from("");
  if (!rawBody.length) return res.status(400).json({ ok: false, error: "empty_body" });

  // Parse only to obtain agentId; the signature hash below is always computed from rawBody.
  let body;
  try {
    body = JSON.parse(rawBody.toString("utf8"));
  } catch (_) {
    return res.status(400).json({ ok: false, error: "invalid_json" });
  }
  if (!Number.isSafeInteger(Number(body.agentId))) {
    return res.status(400).json({ ok: false, error: "invalid_agent_id" });
  }

  const verification = verifyPabalRequest({
    headers: req.headers,
    rawBody,
    agentId: body.agentId,
    brokerAddress: BROKER
  });
  if (!verification.ok) {
    return res.status(401).json({ ok: false, error: verification.reason });
  }

  const action = body.request && body.request.action;
  if (action === "pabal.ping") {
    return res.status(200).json({ ok: true });
  }
  if (action === "security.ask") {
    return res.status(200).json(securityAnswer(body.request.params || {}));
  }
  return res.status(400).json({ ok: false, error: "unsupported_action" });
});

app.listen(PORT, "0.0.0.0", () => {
  console.log(`EYE360 SOLUTIONS Pabal agent listening on ${PORT}`);
});
