import "@fontsource/ibm-plex-mono/latin-500.css";
import "./style.css";
import {
  createElement,
  createIcons,
  ArrowUpRight,
  ArrowDown,
  ArrowRight,
  FileText,
  Play,
  Menu,
  Pause,
  LockKeyhole,
  Satellite,
  RadioTower,
  Download,
  Send,
  ShieldCheck,
  KeyRound,
  Lock,
  Blocks,
  ChevronRight,
  Fingerprint,
} from "lucide";
import { verifyProof } from "./audit.ts";
import { sky } from "./space.ts";
import { demonstrate, type Example } from "./demo.ts";
import propagation from "../public/evidence/propagation-summary.json";
import summary from "../public/evidence/summary.json";

const $ = <T extends HTMLElement = HTMLElement>(s: string) =>
  document.querySelector<T>(s)!;
function el(tag: string, label = "", cls = "") {
  const e = document.createElement(tag);
  e.textContent = label;
  e.className = cls;
  return e;
}
const stages = [
  [
    "Registration",
    "Agent registration",
    "Credentials",
    "A trusted directory signs a credential for each agent. It links a public key to an identity, one permitted action and a five-minute lifetime.",
    "ECDSA · P-256",
  ],
  [
    "Auth request",
    "Signed request",
    "Request →",
    "The orbiter asks to read telemetry. Its signature covers the station, permission, temporary public key, time and a unique random value. The station checks scope, freshness and prior use.",
    "5-second window",
  ],
  [
    "Mutual proof",
    "Mutual authentication",
    "Challenge ⇄",
    "The station signs a fresh challenge with both identities and temporary keys. The orbiter checks the signature and signs a response over the same exchange.",
    "Two signatures",
  ],
  [
    "Session keys",
    "Session keys",
    "Key confirmation ⇄",
    "Each peer independently derives two keys, one for each direction. They confirm possession before opening a channel for up to one minute.",
    "ECDH · HKDF-SHA-256",
  ],
  [
    "Secure channel",
    "Secure communication",
    "Ciphertext →",
    "The orbiter encrypts the message. The station checks its order and integrity, then checks both credentials immediately before it returns the plaintext.",
    "AES-256-GCM",
  ],
  [
    "Audit trail",
    "Closure and audit",
    "Signed checkpoint",
    "Both endpoints close. The local log links the enrollment, any revocation and the outcome by hash. A separate signing key signs the final hash and row count.",
    "SHA-256 · ECDSA",
  ],
];
const icons = [Fingerprint, Send, ShieldCheck, KeyRound, Lock, Blocks];
const num = (i: number) => String(i + 1).padStart(2, "0");
let current = 0;
function choose(i: number) {
  current = i;
  const [, title, packet, explain, material] = stages[i];
  $("#phase").textContent = title;
  $("#packet").textContent = packet;
  $("#explain").textContent = explain;
  $("#material").textContent = material;
  Array.from($("#selector").children).forEach((b, k) =>
    b.setAttribute("aria-pressed", String(k === i)),
  );
  $("#path").className = "phase" + i;
}
stages.forEach(([label], i) => {
  const a = document.createElement("a");
  a.href = "#protocol";
  const meta = el("span");
  meta.append(el("small", num(i), "mono"), el("strong", label));
  a.append(createElement(icons[i]), meta, createElement(ChevronRight));
  a.onclick = () => choose(i);
  $("#steps").append(a);
  const button = document.createElement("button");
  button.append(
    el("span", num(i), "mono"),
    document.createTextNode(label),
    createElement(ArrowRight),
  );
  button.onclick = () => choose(i);
  $("#selector").append(button);
});
choose(0);
$("#next").onclick = () => choose((current + 1) % 6);
const links = Array.from(document.querySelectorAll("nav a"));
const sections = links.map((a) => $(a.getAttribute("href")!));
function mark() {
  const i = sections.reduce(
    (sel, s, i) =>
      s.getBoundingClientRect().top < innerHeight * 0.32 ? i : sel,
    0,
  );
  links.forEach((a, k) => {
    if (k === i) a.setAttribute("aria-current", "location");
    else a.removeAttribute("aria-current");
  });
}
window.addEventListener("scroll", mark, { passive: true });
mark();
const toggle = $("#menu");
function navigation(open: boolean) {
  toggle.setAttribute("aria-expanded", String(open));
  $("#nav").classList.toggle("open", open);
}
toggle.onclick = () =>
  navigation(toggle.getAttribute("aria-expanded") !== "true");
document.addEventListener("click", (e) => {
  if (!toggle.contains(e.target as Node)) navigation(false);
});
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && toggle.getAttribute("aria-expanded") === "true") {
    navigation(false);
    toggle.focus();
  }
});

const scenario = $<HTMLSelectElement>("#scenario"),
  payload = $<HTMLInputElement>("#payload"),
  run = $<HTMLButtonElement>("#run");
const saved = $<HTMLInputElement>("#saved");
const verdict = $("#verdict");
let verificationId = 0;
function reset() {
  verificationId++;
  saved.value = "";
  saved.onchange = null;
  verdict.textContent = "";
  $("#export").onclick = null;
  $<HTMLDetailsElement>("#review").open = false;
  $("#inspect").replaceChildren();
  $("#scenario-note").textContent = [
    "The orbiter can read telemetry. Check the message delivered to the station.",
    "The credential permits reading only. The station should deny a write request.",
    "The directory revokes the orbiter before the station opens the message. The station should withhold it.",
    "The station starts decryption while permission is valid. The directory revokes access before the station can return the message.",
  ][scenario.selectedIndex];
  payload.disabled = scenario.value === "write";
  $("#receipt").hidden = true;
  $("#state").textContent = "Ready";
  $("#state").className = "mono";
  $("#log").replaceChildren(
    ...stages.map(([s], i) => {
      const li = el("li");
      li.append(
        el("span", num(i), "mono"),
        el("span", s),
        el("small", "Waiting"),
      );
      return li;
    }),
  );
}
scenario.onchange = reset;
payload.oninput = reset;
$("#try").onclick = () => {
  scenario.value = "revoke";
  reset();
};
reset();
$("#console").onsubmit = async (event) => {
  event.preventDefault();
  reset();
  run.disabled = scenario.disabled = payload.disabled = true;
  $("#state").textContent = "Running";
  const rows = Array.from($("#log").children);
  try {
    const result = await demonstrate(
      scenario.value as Example,
      payload.value,
      (i, v) => {
        const denied = ["Capability denied", "Credential revoked"].includes(v);
        rows[i - 1].className = denied ? "denied" : "done";
        rows[i - 1].lastElementChild!.textContent = denied
          ? "Denied"
          : i === 6
            ? "Verified"
            : "Complete";
      },
    );
    for (const row of rows)
      if (!row.className) row.lastElementChild!.textContent = "Skipped";
    $("#state").textContent = result.outcome;
    $("#state").classList.add(
      result.outcome === "Delivered" ? "done" : "denied",
    );
    $("#receipt").hidden = false;
    $("#inspect").replaceChildren();
    for (const [name, value] of [
      ["Session ID", result.sid || "No session"],
      ["Ciphertext and tag", result.ciphertext || "No ciphertext"],
      ["Delivered message", result.decoded || "Withheld"],
      ["Audit signing key", result.proof.publicKey],
      ["Audit head", result.proof.head],
      ["From request to audit (browser)", result.elapsed.toFixed(2) + " ms"],
    ]) {
      $("#inspect").append(el("small", name), el("code", value));
    }
    const { publicKey, head } = result.proof;
    saved.onchange = async () => {
      const ticket = ++verificationId;
      const file = saved.files?.[0];
      verdict.className = "";
      verdict.textContent = "";
      if (!file) return;
      if (file.size > 32768) {
        verdict.textContent = "Choose a file of 32 KiB or less.";
        verdict.className = "denied";
        return;
      }
      verdict.textContent = "Verifying…";
      try {
        const proof = JSON.parse(await file.text());
        if (
          !Array.isArray(proof?.rows) ||
          proof.rows.length !== result.proof.rows.length
        )
          throw new Error("Wrong journal length");
        await verifyProof(proof, publicKey, head);
        if (ticket !== verificationId) return;
        verdict.textContent =
          "Verified. The signed journal matches this exchange.";
        verdict.className = "done";
      } catch {
        if (ticket !== verificationId) return;
        verdict.textContent =
          "Could not verify this journal against the current exchange.";
        verdict.className = "denied";
      }
    };
    $("#export").onclick = () => {
      const blob = new Blob([JSON.stringify(result.proof, null, 2)], {
        type: "application/json",
      });
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = "bsaap-audit.json";
      a.click();
      setTimeout(() => URL.revokeObjectURL(a.href), 1000);
    };
  } catch {
    $("#state").textContent =
      "Exchange failed. Use HTTPS and a current browser.";
    $("#state").className = "mono denied";
  } finally {
    run.disabled = scenario.disabled = false;
    payload.disabled = scenario.value === "write";
  }
};

type Stat = { p50: number; p95: number; n: number };
const { times, batches, policies } = summary as {
  times: Record<string, Stat>;
  batches: { pairs: number; batch: Stat; rate: Stat }[];
  policies: { queued: number; pending: number; perPhase: number }[];
};
function filters(id: string, fn: (i: number) => void, initial = 0) {
  const buttons = Array.from(
    document.querySelectorAll<HTMLButtonElement>(id + " button"),
  );
  buttons.forEach(
    (b, i) =>
      (b.onclick = () => {
        buttons.forEach((t) => t.setAttribute("aria-pressed", String(b === t)));
        fn(i);
      }),
  );
  fn(initial);
}
function bar(
  parent: HTMLElement,
  name: string,
  label: string,
  part: number,
  tail?: number,
) {
  const row = el("div", "", "bar");
  const track = el("div", "", "track");
  if (tail !== undefined) {
    const span = el("span");
    span.style.width = 100 * tail + "%";
    track.append(span);
  }
  const fill = el("b");
  fill.style.width = 100 * part + "%";
  track.append(fill);
  row.append(el("span", name), track, el("span", label, "number"));
  parent.append(row);
}
filters(
  "#outcomes",
  (i) => {
    const panel = $("#decisions");
    panel.replaceChildren();
    policies.forEach((p, j) => {
      const n = i ? p.pending : p.queued;
      bar(
        panel,
        ["At handshake", "At receive entry", "Before release"][j],
        n + " / " + p.perPhase,
        n / p.perPhase,
      );
    });
    $("#interpret").textContent = i
      ? "Messages delivered after revocation, out of all queued. Checking at entry let the first message through in each queue. Checking just before release stopped it."
      : "Messages delivered after revocation, out of all queued. When revocation came first, both per-message checks stopped the queue.";
  },
  1,
);
const sample = $<HTMLSelectElement>("#sample");
const cutoff = $<HTMLInputElement>("#cutoff");
function replay() {
  const point = propagation[sample.selectedIndex].replay.find(
    (p) => p.limit === cutoff.valueAsNumber,
  )!;
  $("#limit").textContent = point.limit + " ms";
  cutoff.setAttribute("aria-valuetext", point.limit + " milliseconds");
  const panel = $("#replayed");
  panel.replaceChildren();
  bar(
    panel,
    "Late deliveries",
    point.late + " / " + point.attempts,
    point.late / point.attempts,
  );
  bar(
    panel,
    "Valid but withheld",
    point.withheld + " / " + point.attempts,
    point.withheld / point.attempts,
  );
}
cutoff.oninput = replay;
let delayIndex = 0;
function showPropagation() {
  replay();
  const experiment = propagation[sample.selectedIndex];
  const group =
    delayIndex === 0 ? experiment.total : experiment.conditions[delayIndex - 1];
  const { cached, bounded } = group;
  for (const kind of ["late", "withheld"] as const) {
    const panel = $("#" + kind);
    panel.replaceChildren();
    for (const [policy, label] of [
      [cached, "Last update"],
      [bounded, "Under 30 ms"],
    ] as const) {
      bar(
        panel,
        label,
        policy[kind] + " / " + policy.attempts,
        policy[kind] / policy.attempts,
      );
    }
  }
  const prevented = cached.late - bounded.late;
  const blocked = bounded.withheld - cached.withheld;
  const diff = (n: number) =>
    n === 0 ? "no change in" : Math.abs(n) + (n > 0 ? " fewer" : " more");
  $("#tradeoff").textContent =
    "With a 30 ms limit, we observed " +
    diff(prevented) +
    " deliveries after revocation and " +
    diff(-blocked) +
    " valid messages withheld. Each comparison uses " +
    cached.attempts +
    " messages per policy and status.";
}
sample.onchange = showPropagation;
filters("#delays", (i) => {
  delayIndex = i;
  showPropagation();
});
for (const [name, measure] of [
  ["Median handshake", times.handshake.p50],
  ["95th percentile handshake", times.handshake.p95],
  ["Median full session", times.total.p50],
] as const) {
  const item = el("div");
  item.append(el("span", name), el("strong", measure.toFixed(2) + " ms"));
  $("#metrics").append(item);
}
filters("#views", (i) => {
  const plot = $("#plot");
  plot.replaceChildren();
  const data: [string, Stat][] = i
    ? batches.map((b) => [
        b.pairs + (b.pairs === 1 ? " pair" : " pairs"),
        i === 1 ? b.batch : b.rate,
      ])
    : ["enrollment", "request", "challenge", "keys", "exchange", "audit"].map(
        (k, i) => [stages[i][0], times[k]],
      );
  const max = Math.max(...data.map(([, v]) => v.p95));
  data.forEach(([name, v]) =>
    bar(
      plot,
      name,
      v.p50.toFixed(2) + " / " + v.p95.toFixed(2),
      v.p50 / max,
      v.p95 / max,
    ),
  );
  $("#legend").textContent =
    "Median (orange) / 95th percentile (gray) · " +
    [
      "Milliseconds, 300 individual sessions. The handshake includes stages 2–4.",
      "Milliseconds to finish the whole batch, 20 batches per level.",
      "Completed sessions per second, 20 batches per level.",
    ][i];
});
for (const file of [
  "latency.csv",
  "load.csv",
  "revocation.csv",
  "overhead.csv",
  "environment.json",
  "summary.json",
  "propagation.csv",
  "propagation-run.json",
  "repeat/propagation.csv",
  "repeat/propagation-run.json",
  "propagation-summary.json",
  "repeat/latency.csv",
  "repeat/load.csv",
  "repeat/overhead.csv",
  "repeat/revocation.csv",
  "repeat/summary.json",
  "repeat/environment.json",
]) {
  const a = document.createElement("a");
  a.href = "./evidence/" + file;
  a.textContent = file;
  a.download = file.replace("/", "-");
  const group = file.startsWith("repeat/")
    ? "#repeat-data"
    : file === "propagation-summary.json"
      ? "#both-data"
      : "#initial-data";
  $(group).append(a);
}
createIcons({
  icons: {
    ArrowUpRight,
    ArrowDown,
    ArrowRight,
    FileText,
    Play,
    Menu,
    Pause,
    LockKeyhole,
    Satellite,
    RadioTower,
    Download,
  },
});
sky();
