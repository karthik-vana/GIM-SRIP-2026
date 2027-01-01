import { createElement, Pause, Play } from "lucide";

export function sky() {
  const canvas = document.querySelector<HTMLCanvasElement>("#stars")!;
  const context = canvas.getContext("2d")!;
  function stars() {
    const ratio = Math.min(window.devicePixelRatio, 2);
    canvas.width = canvas.offsetWidth * ratio;
    canvas.height = canvas.offsetHeight * ratio;
    context.scale(ratio, ratio);
    let seed = 3985;
    const next = () => (seed = (seed * 16807) % 2147483647) / 2147483647;
    for (let i = 0; i < (canvas.offsetWidth * canvas.offsetHeight) / 750; i++) {
      const x = next() * canvas.offsetWidth,
        y = next() * canvas.offsetHeight;
      context.fillStyle =
        "rgba(243,243,255," + (0.09 + next() ** 4 * 0.77) + ")";
      context.beginPath();
      context.arc(x, y, 0.22 + next() ** 3 * 0.87, 0, Math.PI * 2);
      context.fill();
    }
  }
  new ResizeObserver(stars).observe(canvas);
  stars();
  const ns = "http://www.w3.org/2000/svg";
  function add(
    tag: string,
    container: Element,
    attrs: Record<string, string | number>,
  ) {
    const el = document.createElementNS(ns, tag);
    for (const [name, val] of Object.entries(attrs))
      el.setAttribute(name, String(val));
    container.append(el);
    return el;
  }
  const paths = document.querySelector("#orbits")!,
    points = document.querySelector("#points")!;
  // Orthographic projection of an inclined circle, clipping its far side
  // against the lunar disk. The signal and endpoints share this geometry.
  function orbit(radius: number, tilt: number, angle: number) {
    const project = (t: number) => {
      const x = radius * Math.cos(t),
        y = radius * Math.sin(t) * Math.sin(tilt),
        z = radius * Math.sin(t) * Math.cos(tilt);
      return {
        x: 400 + x * Math.cos(angle) - y * Math.sin(angle),
        y: 380 + x * Math.sin(angle) + y * Math.cos(angle),
        visible: z >= 0 || x * x + y * y >= 295 ** 2,
      };
    };
    let d = "",
      pen = false;
    for (let i = 0; i <= 720; i++) {
      const p = project((i * Math.PI) / 360);
      if (p.visible)
        d += (pen ? "L" : "M") + p.x.toFixed(1) + " " + p.y.toFixed(1);
      pen = p.visible;
    }
    return { d, project };
  }
  for (const [r, t, a] of [
    [368, 0.32, -0.97],
    [418, 0.46, -0.19],
    [343, 0.21, -0.49],
  ]) {
    const track = orbit(r, t, a);
    add("path", paths, {
      d: track.d,
      stroke: "#fcfcfc",
      "stroke-opacity": 0.38,
      "stroke-width": 0.85,
      "stroke-dasharray": r === 368 ? "3 6" : "1 4",
    });
    for (const pos of [0.85, 2.27, 3.38]) {
      const p = track.project(pos);
      if (p.visible)
        add("circle", paths, {
          cx: p.x,
          cy: p.y,
          r: 2.6,
          fill: "white",
          opacity: 0.83,
        });
    }
  }
  const track = orbit(394, 0.26, -0.46);
  add("path", paths, { d: track.d, stroke: "url(#line)", "stroke-width": 1.7 });
  function position(el: Element, t: number) {
    const p = track.project(t);
    el.setAttribute("transform", "translate(" + p.x + " " + p.y + ")");
  }
  for (const [sel, t] of [
    [".tag.a", 2.65],
    [".tag.b", 0.63],
    [".lock", 1.565],
  ] as const) {
    const el = document.querySelector<HTMLElement>(sel)!,
      p = track.project(t);
    el.style.left = p.x / 8 + "%";
    el.style.top = p.y / 7.6 + "%";
    if (sel === ".lock") continue;
    const group = add("g", points, {});
    position(group, t);
    add("circle", group, { r: 44, fill: "url(#flare)", opacity: 0.56 });
    for (const r of [20, 12])
      add("circle", group, {
        r,
        stroke: "#ff7b39",
        "stroke-width": 1.3,
        fill: "#ff5817",
        "fill-opacity": 0.16,
        opacity: r === 20 ? 0.7 : 1,
      });
    add("circle", group, {
      r: 6,
      fill: "#fff6e4",
      stroke: "#ff7238",
      "stroke-width": 2,
    });
  }
  const signal = add("g", points, {});
  add("circle", signal, { r: 21, fill: "url(#flare)" });
  add("circle", signal, { r: 3.3, fill: "white" });
  const btn = document.querySelector<HTMLButtonElement>("#motion")!;
  const reduced = matchMedia("(prefers-reduced-motion: reduce)");
  let paused = reduced.matches,
    visible = false,
    req = 0,
    last = 0,
    progress = 0.21;
  function render(time: number) {
    if (last) progress += Math.min(time - last, 100) / 8500;
    last = time;
    position(
      signal,
      0.63 + (2.02 * (1 - Math.cos(progress * 2 * Math.PI))) / 2,
    );
    if (visible && !paused) req = requestAnimationFrame(render);
  }
  function update() {
    cancelAnimationFrame(req);
    last = 0;
    btn.replaceChildren(createElement(paused ? Play : Pause));
    btn.setAttribute(
      "aria-label",
      paused ? "Play orbital animation" : "Pause orbital animation",
    );
    render(0);
  }
  new IntersectionObserver((entries) => {
    visible = entries[0].isIntersecting;
    update();
  }).observe(canvas);
  btn.onclick = () => {
    paused = !paused;
    update();
  };
  reduced.addEventListener("change", () => {
    paused = reduced.matches;
    update();
  });
  update();
}
