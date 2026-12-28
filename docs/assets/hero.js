// The folder on the home page. Locked, its files are one block of scrambled
// cubes. Touching the key sorts the same cubes into readable pages.
//
// three.min.js holds only the classes imported here. To add one or update:
//   npm i three esbuild, export the classes from entry.js, then
//   npx esbuild entry.js --bundle --minify --format=esm --outfile=three.min.js
import * as T from './three.min.js';

const hero = document.querySelector('.hero');
const demo = document.querySelector('.demo');
const canvas = demo.querySelector('canvas');
const button = demo.querySelector('button');
const label = demo.querySelector('p');
const still = matchMedia('(prefers-reduced-motion: reduce)');

const SHEETS = 5, COLS = 12, ROWS = 16, SIZE = 0.13;
const COUNT = SHEETS * COLS * ROWS;

let renderer;
try {
  renderer = new T.WebGLRenderer({ canvas, alpha: true, antialias: true });
} catch {
  // No WebGL: the page reads the same without the picture.
}
if (renderer) start();

function start() {
  demo.hidden = false;
  const scene = new T.Scene();
  const camera = new T.PerspectiveCamera(32, 1, 0.1, 50);
  scene.add(new T.HemisphereLight(0xffffff, 0x6f8fa8, 2.1));
  const sun = new T.DirectionalLight(0xffffff, 2.6);
  sun.position.set(-3, 5, 6);
  scene.add(sun);
  const world = new T.Group();
  scene.add(world);

  const solid = (color, options) => new T.MeshStandardMaterial({ color, roughness: 0.55, ...options });
  const slab = (points, radius, depth, material) => {
    const shape = new T.Shape();
    points.forEach(([x, y], i) => {
      const from = points.at(i - 1), to = points[(i + 1) % points.length];
      const near = ([px, py]) => {
        const length = Math.hypot(px - x, py - y), r = Math.min(radius, length / 2);
        return [x + ((px - x) * r) / length, y + ((py - y) * r) / length];
      };
      i ? shape.lineTo(...near(from)) : shape.moveTo(...near(from));
      shape.quadraticCurveTo(x, y, ...near(to));
    });
    const geometry = new T.ExtrudeGeometry(shape, { depth, bevelSize: 0.02, bevelThickness: 0.02, bevelSegments: 3 });
    return new T.Mesh(geometry, material);
  };

  // Folder: a back with a tab, and a front hinged along its bottom edge.
  const back = slab([[-1.5, 0], [1.5, 0], [1.5, 1.95], [-0.1, 1.95], [-0.35, 2.25], [-1.5, 2.25]], 0.13, 0.05, solid(0x014a42));
  back.position.z = -0.62;
  const front = new T.Group();
  front.add(slab([[-1.5, 0], [1.5, 0], [1.5, 1.35], [-1.5, 1.35]], 0.13, 0.05, solid(0x078373)));
  front.position.z = 0.62;
  world.add(back, front);

  // Security key.
  const key = new T.Group();
  key.add(slab([[-0.33, -0.55], [0.33, -0.55], [0.33, 0.55], [-0.33, 0.55]], 0.14, 0.1, solid(0x35506e)));
  const plug = new T.Mesh(new T.BoxGeometry(0.4, 0.42, 0.06), solid(0xd8e0e6, { metalness: 0.5, roughness: 0.35 }));
  plug.position.set(0, -0.75, 0.05);
  const disc = new T.Mesh(new T.CylinderGeometry(0.19, 0.19, 0.05, 40), solid(0xf0b429, { emissive: 0xf0b429, roughness: 0.35 }));
  disc.rotation.x = Math.PI / 2;
  disc.position.set(0, 0.08, 0.13);
  key.add(plug, disc);
  world.add(key);

  // Every cube has a place in the scrambled block and a place on a page.
  const seeded = (() => { let s = 7; return () => (s = (s * 16807) % 2147483647) / 2147483647; })();
  const order = Array.from({ length: COUNT }, (_, i) => i);
  for (let i = COUNT - 1; i > 0; i--) {
    const j = Math.floor(seeded() * (i + 1));
    [order[i], order[j]] = [order[j], order[i]];
  }
  const cubes = new T.InstancedMesh(new T.BoxGeometry(SIZE, SIZE, SIZE), solid(0xffffff, { roughness: 0.7 }), COUNT);
  cubes.frustumCulled = false;
  world.add(cubes);
  const night = [0x0b7f72, 0x14a08f, 0x2d5476, 0x3f6d95, 0x8fd3c6].map((c) => new T.Color(c));
  const lineEnds = [0, 7, 0, 10, 0, 9, 0, 10, 0, 6, 0, 10, 0, 8, 0, 5];
  const items = [];
  for (let s = 0; s < SHEETS; s++) {
    const fan = (s - (SHEETS - 1) / 2) / ((SHEETS - 1) / 2);
    const turn = new T.Quaternion().setFromEuler(new T.Euler(-0.08, 0, -fan * 0.3));
    for (let r = 0; r < ROWS; r++) {
      for (let c = 0; c < COLS; c++) {
        const n = order[items.length];
        const page = new T.Vector3((c - (COLS - 1) / 2) * SIZE, r * SIZE, 0)
          .applyQuaternion(turn)
          .add(new T.Vector3(fan * 0.72, 0.62 + (1 - Math.abs(fan)) * 0.35, -0.42 + s * 0.2));
        const row = ROWS - 1 - r;
        const text = c >= 1 && c <= Math.max(0, lineEnds[(row + s * 2) % ROWS]) && row > 0;
        items.push({
          block: new T.Vector3(((n % 14) - 6.5) * 0.158, 0.3 + (Math.floor(n / 14) % 12) * 0.158, (Math.floor(n / 168) - 2.5) * 0.158),
          page, turn,
          spin: new T.Quaternion().setFromEuler(new T.Euler(seeded() * 0.5 - 0.25, seeded() * 0.5 - 0.25, seeded() * 0.5 - 0.25)),
          dark: night[Math.floor(seeded() * night.length)],
          light: new T.Color(text ? (row < 2 ? 0x016156 : 0x5b7189) : 0xffffff),
          wait: seeded() * 0.35,
        });
      }
    }
  }

  const matrix = new T.Matrix4(), at = new T.Vector3(), rotation = new T.Quaternion(), scale = new T.Vector3(), color = new T.Color();
  const ease = (x) => (x < 0.5 ? 4 * x ** 3 : 1 - (2 - 2 * x) ** 3 / 2);
  const clamp = (x) => Math.min(1, Math.max(0, x));
  let open = false, amount = 0, press = 0, aimX = 0, aimY = 0, x = 0, y = 0, frame = 0, last = 0;

  function draw() {
    items.forEach((item, i) => {
      const t = ease(clamp((amount - item.wait) / 0.65));
      at.lerpVectors(item.block, item.page, t);
      at.y += Math.sin(t * Math.PI) * 0.7;
      rotation.slerpQuaternions(item.spin, item.turn, t);
      // Pages are thin; the scrambled block is made of whole cubes.
      scale.set(1, 1, 1 - 0.75 * t);
      cubes.setMatrixAt(i, matrix.compose(at, rotation, scale));
      cubes.setColorAt(i, color.lerpColors(item.dark, item.light, t));
    });
    cubes.instanceMatrix.needsUpdate = true;
    cubes.instanceColor.needsUpdate = true;
    const t = ease(clamp(amount * 1.6));
    front.rotation.x = 0.42 * t;
    disc.material.emissiveIntensity = 0.25 + press * 0.6;
    key.position.set(2.15 - press * 0.12, 1.05, 0.85 - press * 0.15);
    key.rotation.set(-0.1, -0.35, 0.16);
    world.rotation.set(0.12 + y * 0.08, -0.32 + x * 0.22, 0);
    renderer.render(scene, camera);
  }

  // Draws only while something moves, so an idle page costs nothing.
  function tick(now) {
    const dt = Math.min(0.25, (now - last) / 1000);
    last = now;
    const goal = open ? 1 : 0;
    amount = still.matches ? goal : amount + Math.sign(goal - amount) * Math.min(Math.abs(goal - amount), dt / 1.6);
    press = still.matches ? 0 : Math.max(0, press - dt / 0.9);
    x += (aimX - x) * Math.min(1, dt * 6);
    y += (aimY - y) * Math.min(1, dt * 6);
    draw();
    const moving = amount !== goal || press > 0 || Math.abs(aimX - x) + Math.abs(aimY - y) > 0.002;
    frame = moving ? requestAnimationFrame(tick) : 0;
  }
  const wake = () => {
    if (!frame) {
      last = performance.now();
      frame = requestAnimationFrame(tick);
    }
  };

  function toggle() {
    open = !open;
    press = 1;
    hero.classList.toggle('open', open);
    button.textContent = open ? 'Lock now' : 'Touch the key';
    label.textContent = open
      ? 'Unlocked. Only the programs you approved can open these files.'
      : 'Locked. Your files are scrambled, and no program can read them.';
    wake();
  }
  button.addEventListener('click', toggle);
  canvas.addEventListener('click', toggle);
  hero.addEventListener('pointermove', (event) => {
    if (still.matches || event.pointerType === 'touch') return;
    aimX = (event.clientX / innerWidth) * 2 - 1;
    aimY = (event.clientY / innerHeight) * 2 - 1;
    wake();
  });

  new ResizeObserver(() => {
    const { clientWidth: w, clientHeight: h } = canvas;
    if (!w || !h) return;
    renderer.setPixelRatio(Math.min(devicePixelRatio, 2));
    renderer.setSize(w, h, false);
    camera.aspect = w / h;
    // Step back on narrow screens so the key stays in view.
    camera.position.set(0.35, 1.75, Math.max(7.6, 9.8 / camera.aspect));
    camera.lookAt(0.35, 1.3, 0);
    camera.updateProjectionMatrix();
    draw();
  }).observe(canvas);
}
