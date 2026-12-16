// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya
//
// Offline playback only. Screens are 1280 × 900 captures from the example
// sessions. Targets are points in those screens, in pixels. Commands are
// displayed as text. No ledger, account, files or network access is needed.
"use strict";

const chapters = {
  receive: [
    {
      seconds: 6.8, role: "Recipient", title: "One record, two proofs",
      action: "Create a practice inbox. Both proofs cover the same report and the same checkpoint.",
      why: "The local rule requires two witnesses. The first file has one signature. The second has both.",
      command: "bash examples/trust-workflow/prepare.sh \\\n    build/gcc-debug/bin/kanhe build/inbox",
      output: "Prepared a.cbor (one witness), b.cbor (two), report.txt\nand local trust inputs.",
    },
    {
      seconds: 7, role: "Recipient", title: "Read the decision",
      action: "Verify a.cbor with the report and your own policy. The file matches. One trusted signature is missing.",
      why: "Exit 3 means stop. Ask for the missing signature on this checkpoint. Keep the local rule intact.",
      command: "cd build/inbox\n$ kanhe verify a.cbor --policy recipient.kanhepolicy \\\n    --attachment report.txt=report.txt",
      output: "Evidence: verified\nLocal policy: unmet\nTrusted witnesses: 1 (minimum 2)\n  insufficient_witnesses\nAuthorization: not evaluated",
    },
    {
      seconds: 3.8, role: "Recipient", title: "Open the offline page",
      action: "Open kanhe-verify.html. Choose recipient.kanhepolicy under Recipient policy.",
      why: "In a real review, get the policy from your organization. Confirm its SHA-256 separately.",
      image: "verify/01-open", point: [269, 368], click: true,
    },
    {
      seconds: 3.1, role: "Recipient", title: "Add the original file",
      action: "Under Attachments to check, choose report.txt.",
      why: "A commitment identifies bytes. Checking those bytes requires the original file and an opening in the proof.",
      image: "verify/02-rule", point: [268, 669], click: true,
    },
    {
      seconds: 2.8, role: "Recipient", title: "Choose a.cbor",
      action: "Select the first evidence bundle. The original bytes stay on this device.",
      why: "The browser runs the record verifier locally. No account is required.",
      image: "verify/03-file", point: [640, 237], click: true,
    },
    {
      seconds: 4.6, role: "Recipient", title: "Wait for a witness",
      action: "The signatures check out. Only one of the two required witnesses has signed.",
      why: "The amber result keeps this case on hold. A correctly signed record can still fall short of your requirements.",
      image: "verify/04-one", point: [738, 56],
    },
    {
      seconds: 2.8, role: "Recipient", title: "Replace the proof",
      action: "Choose b.cbor. Keep the same policy and the same attachment.",
      why: "The second witness signed the same checkpoint. No local threshold has changed.",
      image: "verify/05-add", point: [640, 482], click: true,
    },
    {
      seconds: 4.1, role: "Recipient", title: "Confirm both checks",
      action: "Read the issuer, local policy digest and witness count. The report matches, and both witnesses count.",
      why: "Check the business decision separately. A passing verification cannot authorize a payment.",
      image: "verify/06-both", point: [616, 217],
    },
    {
      seconds: 3.4, role: "Recipient", title: "Keep an audit copy",
      action: "Save the JSON report with the exact policy and evidence that produced it.",
      why: "The report can include disclosed values. Protect it and retain the originals so someone else can verify again.",
      image: "verify/07-save", point: [307, 450], click: true,
    },
    {
      seconds: 4.2, role: "Control case", title: "Change one file",
      action: "Try a different file named report.txt. Its bytes no longer match the signed commitment.",
      why: "Verification fails. Policy evaluation stops. Request the original before proceeding.",
      image: "verify/08-altered", point: [481, 33],
    },
  ],
  review: [
    {
      seconds: 3.7, role: "Owner", title: "Limit the agent",
      action: "In a separate console exercise, add drafter under Automation. Name its model and responsible person.",
      why: "Grant only document registration. The agent signs as a machine. Its owner stays accountable.",
      image: "approve/01-agent", point: [569, 299],
    },
    {
      seconds: 3.2, role: "Owner", title: "Require approval",
      action: "Select Others must approve what they sign.",
      why: "The request will wait for eligible reviewers. The agent cannot approve its own work.",
      image: "approve/02-start", point: [341, 637], click: true,
    },
    {
      seconds: 3, role: "Owner", title: "Choose Reviewer A",
      action: "Set the threshold to two approvals within seven days. Select the first reviewer.",
      why: "Start with two separate people, each with their own account and passkey.",
      image: "approve/03-rule", point: [360, 476], click: true,
    },
    {
      seconds: 2.6, role: "Owner", title: "Choose Reviewer B",
      action: "Select the second reviewer. Leave the other accounts clear.",
      why: "A threshold of two from this pair means both people must approve.",
      image: "approve/04-first", point: [360, 520], click: true,
    },
    {
      seconds: 3.6, role: "Owner", title: "Register the agent",
      action: "Check both names, confirm the rule and complete registration and delegation.",
      why: "Keep the generated credentials private. Only this exercise opts in to revealing the proposed fields.",
      image: "approve/05-submit", point: [382, 762], click: true,
    },
    {
      seconds: 8.5, role: "Agent", title: "Submit a revision",
      action: "The MCP client submits a purchase order that replaces the previous version. The request is on hold.",
      why: "The operator enabled field sharing for this synthetic example. Everyone who can read this request can read the shared values.",
      command: 'kanhe mcp --server "$SERVER" --ledger-id "$LEDGER_ID" \\\n    --token-file drafter.token --as drafter.key \\\n    --passphrase-file drafter.passphrase \\\n    --files drafter-files --cache agent-cache \\\n    --show-approval-fields < draft.jsonl',
      output: '"held_for_approval": true,\n"recorded": false,\n"fields_shown": true',
    },
    {
      seconds: 3, role: "Reviewer A", title: "Open Approvals",
      action: "Choose Register a document. Check who sent it, who may sign and when the request expires.",
      why: "Two approvals are still outstanding. The previous version remains current.",
      image: "approve/06-inbox", point: [415, 318], click: true,
    },
    {
      seconds: 5, role: "Reviewer A", title: "Compare the values",
      action: "Account 001 becomes 002. The amount rises from 1,200 to 1,400 HKD. Order 7 becomes Order 8.",
      why: "Check the new account with a known contact. A signature identifies the signer. Account ownership needs independent confirmation.",
      image: "approve/07-changes", point: [1104, 354],
    },
    {
      seconds: 4.2, role: "Reviewer A", title: "Match the statement",
      action: "Compare the full statement ID with the one on a separately trusted device. Inspect the unchanged fields too.",
      why: "Approvals bind to this exact statement. Changing the proposed values requires fresh approvals.",
      image: "approve/08-details", point: [966, 405],
    },
    {
      seconds: 3.5, role: "Reviewer A", title: "Approve in person",
      action: "If the comparison and business checks pass, select Approve with your passkey.",
      why: "The browser checks the challenge for this statement. The passkey prompt is omitted from the recording.",
      image: "approve/09-approve", point: [400, 783], click: true,
    },
    {
      seconds: 3.4, role: "Reviewer A", title: "One more required",
      action: "Read Still needed. The first approval is recorded, and the revision is still pending.",
      why: "The first reviewer cannot complete a two-person rule alone.",
      image: "approve/10-waiting", point: [665, 303],
    },
    {
      seconds: 5, role: "Reviewer B", title: "Respect missing data",
      action: "B can compare the public reference only. The earlier private values are unavailable to this account.",
      why: "Unknown values must stay unknown. Stop until an authorized independent check resolves the gap.",
      image: "approve/11-restricted", point: [604, 382],
    },
    {
      seconds: 3.8, role: "Reviewer B", title: "Confirm the same ID",
      action: "After the separate review, B checks the same statement and uses a different passkey.",
      why: "Decline or leave the request pending if any detail is unresolved.",
      image: "approve/12-approve", point: [400, 783], click: true,
    },
    {
      seconds: 4, role: "Reviewer B", title: "Registration complete",
      action: "The ledger registers the new version after both approvals. Match the ID to the one reviewed.",
      why: "Only the revision was registered. The exercise sends no payment.",
      image: "approve/13-confirmed", point: [782, 151],
    },
  ],
  recover: [
    {
      seconds: 4.3, role: "Operator", title: "Read the two heights",
      action: "Open Node and trust. Example Office shows 11 entries and 11 verified on this open.",
      why: "Availability and history checks answer different questions. A node may be serving while it checks an earlier snapshot.",
      image: "node/node", point: [1053, 210],
    },
    {
      seconds: 4, role: "Operator", title: "Check the checkpoint",
      action: "Read the latest checkpoint and the signatures stored for it. Then inspect the signing and storage keys.",
      why: "A stored signature counts for a recipient only if the recipient trusts that witness.",
      image: "node/node", point: [506, 426],
    },
    {
      seconds: 6.8, role: "Operator", title: "Rehearse recovery",
      action: "In Example Archive’s maintenance window, check one sealed copy offline. Enter its code privately at the prompt.",
      why: "The check replays the archived log in memory. It records success locally and leaves the live ledger in place.",
      command: 'kanhe-console backup check "$SEALED" \\\n    --ledger "$LEDGER" --json',
      output: '"entries": 6,\n"files": 11,\n"in_memory": true',
    },
    {
      seconds: 5, role: "Operator", title: "Check what is covered",
      action: "This backup reached entry 6. The live ledger has reached 7. Keep a newer verified copy.",
      why: "Rehearse a full restore and sign-in in a separate directory before relying on a recovery procedure.",
      image: "node/drill", point: [1026, 737],
    },
  ],
};

const $ = (id) => document.getElementById(id);
const scenes = [];
let duration = 0;
for (const [chapter, steps] of Object.entries(chapters)) {
  for (const step of steps) {
    scenes.push({ ...step, chapter, start: duration });
    duration = Math.round((duration + step.seconds) * 10) / 10;
  }
}
const reduced = matchMedia("(prefers-reduced-motion: reduce)").matches;
const tabs = [...document.querySelectorAll("[data-chapter]")];
const pad = (number) => String(number).padStart(2, "0");
const clock = (t) => pad(Math.floor(t / 60)) + ":" + pad(Math.floor(t % 60));
let elapsed = 0;
let current = -1;
let playing = false;
let frame, lastTick;

function show(step) {
  for (const tab of tabs) {
    if (tab.dataset.chapter === step.chapter) tab.setAttribute("aria-current", "step");
    else tab.removeAttribute("aria-current");
  }
  $("step").textContent = pad(current + 1) + " / " + scenes.length;
  for (const id of ["role", "title", "action", "why"]) $(id).textContent = step[id];
  $("terminal").hidden = !!step.image;
  $("pointer").toggleAttribute("hidden", !step.image);
  $("screen").hidden = $("original").hidden = !step.image;
  if (step.image) {
    $("screen").alt = step.action;
    $("screen").src = $("original").href = "media/" + step.image + ".png";
  }
  $("prev").disabled = current === 0;
  $("next").disabled = current === scenes.length - 1;
}

// Keep the button's text node between pointer-down and pointer-up. WebKit can
// drop a click if a frame replaces the label while the button is pressed.
function setText(id, value) {
  const node = $(id);
  if (node.textContent !== value) node.textContent = value;
}

// Playback and seeking use the same timeline. A seek never runs a command.
function draw(time) {
  elapsed = Math.min(duration, Math.max(0, time));
  const index = scenes.findLastIndex((step) => step.start <= elapsed);
  const step = scenes[index];
  if (current !== index) {
    current = index;
    show(step);
  }
  const progress = (elapsed - step.start) / step.seconds;
  if (step.command) {
    const typed = reduced ? 1 : Math.min(1, progress / .62);
    setText("command", step.command.slice(0, Math.floor(step.command.length * typed)));
    setText("output", typed === 1 ? step.output : "");
    $("ring").hidden = true;
  } else {
    const [x, y] = step.point;
    const [fromX, fromY] = scenes[index - 1]?.point || [120, 168];
    const t = Math.min(1, progress / .32);
    const move = t * t * (3 - 2 * t);
    const place = (node, left, top) => {
      node.style.left = (100 * left / 1280) + "%";
      node.style.top = (100 * top / 900) + "%";
    };
    place($("pointer"), fromX + (x - fromX) * move, fromY + (y - fromY) * move);
    $("ring").hidden = !reduced && (t < 1 || (step.click && progress < .72));
    place($("ring"), x, y);
  }
  $("time").value = elapsed;
  setText("clock", clock(elapsed) + " / " + clock(duration));
  setText("play", elapsed >= duration ? "Replay" : playing ? "Pause" : "Play");
}

function pause() {
  playing = false;
  cancelAnimationFrame(frame);
  draw(elapsed);
}

function tick(now) {
  const delta = Math.max(0, now - lastTick) / 1000;
  lastTick = now;
  draw(elapsed + delta * Number($("rate").value));
  if (elapsed >= duration) pause();
  else frame = requestAnimationFrame(tick);
}

function toggle() {
  if (playing) return pause();
  if (elapsed >= duration) draw(0);
  playing = true;
  lastTick = performance.now();
  frame = requestAnimationFrame(tick);
}

function visit(index) {
  const step = scenes[Math.max(0, Math.min(index, scenes.length - 1))];
  pause();
  draw(step.start + step.seconds * .9);
}

tabs.forEach((tab) => tab.addEventListener("click", () => {
  const first = scenes.findIndex((step) => step.chapter === tab.dataset.chapter);
  if (playing) draw(scenes[first].start);
  else visit(first);
}));
$("play").addEventListener("click", toggle);
$("prev").addEventListener("click", () => visit(current - 1));
$("next").addEventListener("click", () => visit(current + 1));
$("time").max = duration;
$("time").addEventListener("input", (event) => {
  const time = Number(event.target.value);
  pause();
  draw(time);
});
$("original").addEventListener("click", pause);
document.addEventListener("visibilitychange", () => { if (document.hidden) pause(); });
document.addEventListener("keydown", (event) => {
  if (event.altKey || event.ctrlKey || event.metaKey || event.target.matches("select,input")) return;
  if (event.key === " " && event.target.matches("button")) return;
  if (event.key === " ") toggle();
  else if (event.key === "ArrowLeft") visit(current - 1);
  else if (event.key === "ArrowRight") visit(current + 1);
  else if (event.key === "Home") { pause(); draw(0); }
  else if (event.key === "End") visit(scenes.length - 1);
  else return;
  event.preventDefault();
});

const first = scenes.findIndex((step) => step.chapter === location.hash.slice(1));
draw(scenes[Math.max(0, first)].start);
if (!reduced) toggle();
