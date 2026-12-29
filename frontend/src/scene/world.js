import {
  AdditiveBlending, BufferGeometry, CanvasTexture, CapsuleGeometry, Color, DoubleSide, Euler, Float32BufferAttribute, Group,
  InstancedBufferAttribute, InstancedBufferGeometry, InstancedMesh, LineSegments, Matrix4, Mesh, PerspectiveCamera, PlaneGeometry, Quaternion, Scene,
  ShaderMaterial, SphereGeometry, TorusGeometry, Vector3, WebGLRenderer,
} from 'three'
import { caughtBy, stage } from './bus'

// The city is a function of direction, not a picture. The glass can therefore bend
// the real view by asking for the colour in a bent direction, with no extra render
// pass. That keeps true refraction affordable on a phone.
const SKY = /* glsl */`
uniform float uT, uDay;
float h1(float n){ return fract(sin(n*127.1)*43758.5453); }
float h2(vec2 p){ return fract(sin(dot(p, vec2(127.1,311.7)))*43758.5453); }
vec3 haze(float el, float sun){
  float hz = exp(-abs(el)*4.2);
  vec3 night = mix(vec3(.006,.018,.022), vec3(.022,.105,.118), hz) + vec3(.62,.50,.40)*sun*pow(hz, 1.8)*.50;
  vec3 day = mix(vec3(.71,.80,.82), vec3(.92,.945,.935), hz) + vec3(.06,.03,-.01)*sun*hz;
  return mix(night, day, uDay);
}
// focus 0 is the open air, where lamps are soft discs. focus 1 is through glass, where they are sharp.
vec3 sky(vec3 d, float focus){
  float az = atan(d.z, d.x), el = d.y + .05;
  float wet = step(el, 0.);
  if (wet > .5) { el = -el*1.25; az += sin(el*90. + uT*.6)*.006*(1. + el*8.); }
  float sun = pow(max(0., cos(az + 1.02)), 5.);
  vec3 col = haze(el, sun);
  if (el < .42) for (int i = 0; i < 3; i++) { // no roof or mast reaches higher
    float k = float(i), f = 15. - k*4.;
    float a = az*f + k*7.3, id = floor(a), u = fract(a);
    float r = h1(id + k*51.);
    float top = .035 + r*r*(.17 + k*.13);
    top += step(.62, u)*step(.5, h1(id*3.1 + k))*.035;
    if (el > top + .056) continue;
    float edge = smoothstep(.0, .07, u)*smoothstep(1., .93, u);
    float body = smoothstep(top + .008, top - .008, el)*edge;
    vec3 wall = mix(haze(el, sun), mix(vec3(.007,.017,.020), vec3(.56,.665,.68), uDay), .30 + k*.24);
    vec2 grid = vec2(u*(15. - k), el*f*(15. - k)*.8), cell = floor(grid);
    float on = step(.80, h2(cell + id*13.7 + k*91.))*step(.0, el - .004);
    float far = length(fract(grid) - .5), wide = mix(.47, .24, focus);
    float disc = smoothstep(wide, wide*.62, far)*(.65 + .5*h2(cell + 3.7));
    vec3 lamp = mix(vec3(1.,.88,.70), vec3(.46,.90,.93), step(.62, h2(cell.yx + id)));
    wall += lamp*on*disc*(.13 + .22*k)*(1. + focus*1.6)*(1. - uDay*.93)*(1. - wet*.5);
    float mast = step(.86, r)*smoothstep(.012, .0, abs(u - .5))*smoothstep(top + .055, top, el)*step(top, el);
    col = mix(col, wall, body);
    col += vec3(1.,.30,.25)*mast*(1. - uDay)*(.35 + .35*sin(uT*1.6 + id));
  }
  return mix(col, col*mix(.42, .90, uDay) + vec3(.004,.010,.018)*(1. - uDay), wet);
}`

const skyMaterial = (shared) => new ShaderMaterial({
  depthWrite: false, depthTest: false, uniforms: shared,
  vertexShader: 'varying vec3 vD; void main(){ vD = position; vec4 p = projectionMatrix*mat4(mat3(viewMatrix))*vec4(position, 1.); gl_Position = p.xyww; }',
  fragmentShader: `${SKY}
uniform float uDim; varying vec3 vD;
void main(){
  vec3 c = sky(normalize(vD), 0.);
  c = mix(c, haze(normalize(vD).y + .05, 0.), uDim);
  c += (h2(gl_FragCoord.xy + fract(uT))-.5)*.012;
  gl_FragColor = vec4(c, 1.);
}`,
  side: DoubleSide,
})

const glassMaterial = (shared, extra) => new ShaderMaterial({
  transparent: true, depthWrite: false, side: DoubleSide,
  uniforms: { ...shared, uHot: { value: 0 }, uHue: { value: new Color('#ff2b3d') }, uFocus: { value: 0 }, uAlpha: { value: 0.95 }, ...extra },
  vertexShader: `varying vec3 vN, vW;
void main(){
  mat4 m = modelMatrix;
  #ifdef USE_INSTANCING
    m = m*instanceMatrix;
  #endif
  vec4 w = m*vec4(position, 1.); vW = w.xyz; vN = normalize(mat3(m)*normal);
  gl_Position = projectionMatrix*viewMatrix*w;
}`,
  fragmentShader: `${SKY}
uniform float uHot, uFocus, uAlpha; uniform vec3 uHue; varying vec3 vN, vW;
void main(){
  vec3 V = normalize(vW - cameraPosition), N = normalize(vN);
  if (dot(V, N) > 0.) N = -N;
  float fr = pow(1. - max(0., -dot(V, N)), 3.);
  // Where the surface curves away fast, whole streets shrink into one pixel and would sparkle.
  // There the view melts into plain haze, so the glass reads as one smooth pour.
  vec3 ra = refract(V, N, .76), rb = refract(V, N, .70), rr = reflect(V, N);
  float melt = smoothstep(.0015, .011, length(fwidth(ra))), melr = smoothstep(.002, .014, length(fwidth(rr)));
  vec3 a = haze(ra.y + .05, .35)*1.25, b = haze(rb.y + .05, .35)*1.25;
  // The city is the costly part, so it is only worked out where it will be seen.
  if (melt < .99) { a = mix(sky(ra, .3), a, melt); b = mix(sky(rb, .3), b, melt); }
  vec3 body = vec3(a.r, mix(a.g, b.g, .5), b.b)*mix(1.7, 1.02, uDay) + vec3(.018,.052,.056)*(1. - uDay);
  vec3 refl = haze(rr.y + .05, .35);
  if (melr < .99) refl = mix(sky(rr, .2), refl, melr);
  vec3 L = normalize(vec3(-.35, .8, .5));
  float hl = max(0., dot(rr, L)), spec = pow(hl, 90.) + pow(hl, 9.)*.16;
  float side = pow(max(0., dot(rr, normalize(vec3(.6, .1, -.8)))), 10.);
  vec3 c = mix(body, refl*1.4, .25 + fr*.6);
  c += mix(vec3(.76,.95,.95)*.42, vec3(1.)*.5, uDay)*fr;
  // A thin film of oil: the colour follows its thickness and the angle you look from, as on a wet street.
  float film = (1.15 + .45*sin(vW.y*1.1 + uT*.13) + .30*sin(vW.z*1.5 - vW.x*.8 + uT*.09))*(1.9 - 1.1*fr);
  vec3 oil = .5 + .5*cos(6.2831*(film*vec3(1., 1.22, 1.48) + vec3(.02, .34, .62)));
  float wash = (.22 + fr*1.5)*(1. - uHot*.85);
  // Light adds up against the night. Against a bright sky the film can only take light away.
  c += (oil - .32)*.36*wash*(1. - uDay);
  c = mix(c, min(c, vec3(1.05))*(.50 + oil*.52), uDay*min(.85, wash + .18));
  c += vec3(1.)*spec*1.3 + vec3(1.,.86,.72)*side*mix(.8, .4, uDay);
  c += vec3(.55,.92,.95)*uFocus*(.10 + fr*.6);
  c = mix(c, uHue*(.55 + fr*1.6), uHot*.8);
  gl_FragColor = vec4(c, clamp(uAlpha*(.45 + fr) + spec + uHot*.3, 0., 1.));
}`,
})

const SPAN = 26
const GAP = 2.9

function atlas(chars) {
  const size = 1024, n = 16, cell = size/n
  const cv = document.createElement('canvas')
  cv.width = cv.height = size
  const g = cv.getContext('2d')
  g.fillStyle = '#fff'
  g.textAlign = 'center'
  g.textBaseline = 'middle'
  g.font = `600 ${cell*0.7}px "Google Sans Code", ui-monospace, monospace`
  chars.forEach((c, i) => g.fillText(c, (i % n + 0.5)*cell, (Math.floor(i/n) + 0.53)*cell))
  const t = new CanvasTexture(cv)
  t.anisotropy = 4
  return t
}

const IDLE = 'Meeting notes for Thursday. The supplier agreed to the new delivery dates and will send a corrected invoice. Please review the attached plan and add your comments before noon. '

/** Every character of the text becomes one glyph, with the risk of the sentence it came from. */
function glyphsOf(text, result, count) {
  const flagged = result && result.action !== 'allow'
  const parts = flagged && result.segments?.length ? result.segments : [{ text, risk: flagged ? 1 : 0 }]
  // Text recovered from under a disguise joins the stream, in the open for the first time.
  const found = flagged ? (result.hidden_content || []).map((h) => ({ text: `${h.text} `, risk: 1 })) : []
  const all = []
  for (const p of [...found, ...parts]) for (const c of p.text.replace(/\s+/g, ' ')) all.push([c, p.risk])
  // The stream shows a part of a long text. It has to be the part that matters.
  let from = 0
  if (all.length > count) {
    const hit = all.findIndex(([, r]) => r >= 0.5)
    if (hit > 0) from = Math.max(0, Math.min(hit - Math.floor(count*0.35), all.length - count))
  }
  const src = all.length ? all.slice(from, from + count) : [[' ', 0]]
  const table = new Map()
  const index = new Float32Array(count), risk = new Float32Array(count)
  for (let i = 0; i < count; i++) {
    const [c, r] = src[i % src.length]
    if (!table.has(c) && table.size < 255) table.set(c, table.size)
    index[i] = c === ' ' ? -1 : table.get(c) ?? -1
    risk[i] = r >= 0.35 ? r : 0
  }
  return { index, risk, chars: [...table.keys()] }
}

const streamMaterial = (shared, lanes) => new ShaderMaterial({
  transparent: true, depthWrite: false,
  uniforms: { ...shared, uMap: { value: null }, uFlow: { value: 0 }, uFront: { value: 99 }, uKnown: { value: 0 }, uGate: { value: 99 }, uHue: { value: new Color('#ff2b3d') }, uInk: { value: new Color() }, uCalm: { value: new Color() }, uFade: { value: 1 }, uTall: { value: 0 } },
  vertexShader: `attribute vec4 aSeat; attribute vec2 aMark; // seat: along, lane, seed, unused. mark: glyph, risk
uniform float uT, uFlow, uFront, uKnown, uGate, uTall; varying vec2 vU; varying float vRisk, vA, vPast;
void main(){
  float x = mod(aSeat.x + uFlow, ${SPAN}.) - ${SPAN / 2}.;
  float lane = aSeat.y;
  float ang = lane/${lanes}.*6.2831 + x*.10 + uT*.03;
  float squeeze = 1.05 + .75*smoothstep(4., 12., abs(x));
  vec3 p = vec3(x, sin(ang)*squeeze, cos(ang)*squeeze);
  float past = max(0., x - uGate)*aMark.y*uKnown;
  float seed = aSeat.z;
  p.yz *= 1. + past*(1.1 + seed*1.6);
  p.x -= past*(.35 + seed*.3);
  p.y += sin(past*3. + seed*20.)*.12*past;
  float spin = past*(seed - .5)*3.;
  vec2 q = position.xy*(.30 + .05*aMark.y*uKnown);
  q = mat2(cos(spin), -sin(spin), sin(spin), cos(spin))*q;
  vec4 v = viewMatrix*vec4(p, 1.);
  // Letters keep their upright, readable side towards the viewer while the line runs along the axis.
  vec3 ax = normalize((viewMatrix*vec4(1.,0.,0.,0.)).xyz);
  v.xyz += ax*q.x + vec3(0., 1., 0.)*q.y;
  gl_Position = projectionMatrix*v;
  // Keep the letters out of the column (or, on a phone, the lower half) where the page has its words.
  vec2 ndc = gl_Position.xy/max(gl_Position.w, .01);
  float clear = mix(smoothstep(-.38, .02, ndc.x), smoothstep(-.35, .1, ndc.y), uTall);
  vec2 c = vec2(mod(aMark.x, 16.), floor(aMark.x/16.));
  vU = (c + vec2(uv.x, 1. - uv.y))/16.; vU.y = 1. - vU.y;
  vRisk = aMark.y*uKnown; vPast = past;
  float ends = smoothstep(${SPAN / 2}., ${SPAN / 2 - 4}., abs(x));
  vA = step(0., aMark.x)*ends*smoothstep(uFront, uFront - 1.5, x)*exp(-past*.55)*mix(.45, 1., smoothstep(-1.3, 1.3, p.z))*mix(.07, 1., clear);
}`,
  fragmentShader: `uniform sampler2D uMap; uniform vec3 uHue, uInk, uCalm; uniform float uFade, uKnown; varying vec2 vU; varying float vRisk, vA, vPast;
void main(){
  float a = texture2D(uMap, vU).a;
  vec3 c = mix(mix(uInk, uCalm, uKnown*.55), uHue*1.25, clamp(vRisk*1.4, 0., 1.));
  gl_FragColor = vec4(c, a*vA*uFade);
  if (gl_FragColor.a < .02) discard;
}`,
})

// pos, target, how far the subject moves aside (share of width), how much the city fades
const VIEWS = {
  home: [[-9.6, 1.9, 7.4], [0.3, 0.25, 0], 0.235, 0],
  lens: [[-10.5, 2.6, 9.5], [-2, 0.4, 0], 0.3, 0.66],
  ring0: [[-7.6, 1.0, 5.2], [-2.9, 0, 0], 0.2, 0.1],
  ring1: [[-4.6, 1.2, 5.4], [0, 0, 0], 0.2, 0.1],
  ring2: [[-1.6, 0.8, 5.6], [2.9, 0, 0], 0.2, 0.1],
  judge: [[3.2, 2.4, 6.2], [6.4, 2.3, -1.4], 0.18, 0.15],
  calm: [[-9, 3.2, 17], [0, -2.6, 0], 0.2, 0.68],
  aside: [[-9, 3.2, 17], [0, -3.1, 0], -0.24, 0.76],
  work: [[-10.4, 2.4, 9.4], [0.4, 0.2, 0], 0.17, 0.45],
  high: [[-3, 8.5, 13], [0, -1.5, 0], 0, 0.68],
}

/** Gives a ring slow swells, like poured glass, with exact normals so no seam or facet shows. */
function swell(g) {
  const p = g.getAttribute('position'), n = g.getAttribute('normal')
  const { radius: R, tube: r } = g.parameters
  const at = (u, v) => {
    const thick = r*(1 + 0.17*Math.sin(2*u + 0.4) + 0.07*Math.sin(3*u + 1.3)), lean = 0.12*Math.sin(2*u + 0.6), c = R + thick*0.8*Math.cos(v)
    return new Vector3(c*Math.cos(u), c*Math.sin(u), thick*1.35*Math.sin(v) + lean)
  }
  const { radialSegments: a, tubularSegments: b } = g.parameters, h = 1e-3
  for (let j = 0, k = 0; j <= a; j++) for (let i = 0; i <= b; i++, k++) {
    const u = i/b*Math.PI*2, v = j/a*Math.PI*2, o = at(u, v)
    const normal = at(u + h, v).sub(o).cross(at(u, v + h).sub(o)).normalize()
    p.setXYZ(k, o.x, o.y, o.z)
    n.setXYZ(k, normal.x, normal.y, normal.z)
  }
}

export function createWorld(canvas, onReady = () => {}) {
  const small = Math.min(window.innerWidth, window.innerHeight) < 600
  const renderer = new WebGLRenderer({ canvas, antialias: !small, powerPreference: 'high-performance' })
  const top = Math.min(window.devicePixelRatio || 1, small ? 1.5 : 1.4)
  let ratio = top
  const scene = new Scene()
  const camera = new PerspectiveCamera(38, 1, 0.1, 80)
  const shared = { uT: { value: 0 }, uDay: { value: stage.state.day ? 1 : 0 }, uDim: { value: 0 } }

  const sky = new Mesh(new SphereGeometry(20, 24, 16), skyMaterial(shared))
  sky.renderOrder = -10
  sky.frustumCulled = false
  scene.add(sky)

  // Ring one is a liquid lens: it bends what is on the surface away from what is under it.
  // Ring two is a string of polished beads, each standing for a family of known phrases.
  // Ring three is two rings through each other: one model for wording, one for meaning.
  const turn = new Quaternion().setFromEuler(new Euler(0, Math.PI/2, 0))
  const rings = [0, 1, 2].map((i) => { const g = new Group(); g.position.x = (i - 1)*GAP; scene.add(g); return g })
  const mats = [glassMaterial(shared), glassMaterial(shared), glassMaterial(shared), glassMaterial(shared)]
  const liquid = new TorusGeometry(1.95, 0.36, small ? 28 : 44, small ? 120 : 200)
  swell(liquid)
  const prism = new Mesh(liquid, mats[0])
  prism.quaternion.copy(turn)
  rings[0].add(prism)
  const teeth = new InstancedMesh(new CapsuleGeometry(0.19, 0.3, 10, 24).rotateZ(Math.PI/2), mats[1], 20)
  const m4 = new Matrix4(), e = new Euler()
  for (let i = 0; i < 20; i++) {
    const a = i/20*Math.PI*2, long = i % 3 === 0 ? 1.45 : i % 3 === 1 ? 1 : 0.72
    m4.compose(new Vector3(0, Math.cos(a)*1.95, Math.sin(a)*1.95), new Quaternion().setFromEuler(e.set(a, 0, 0)), new Vector3(long, 1, 1))
    teeth.setMatrixAt(i, m4)
  }
  rings[1].add(teeth)
  const wording = new Mesh(new TorusGeometry(2.0, 0.15, 20, 120), mats[2])
  const meaning = new Mesh(new TorusGeometry(1.7, 0.24, 24, 120), mats[2])
  wording.quaternion.copy(turn)
  meaning.quaternion.copy(turn)
  rings[2].add(wording, meaning)
  const judge = new Group()
  const eye = new Mesh(new SphereGeometry(0.46, 40, 28), mats[3])
  const cage = new Group()
  for (const tilt of [0, 1.05, 2.1]) {
    const orbit = new Mesh(new TorusGeometry(0.74, 0.035, 16, 96), mats[3])
    orbit.rotation.set(tilt, tilt*0.7, 0)
    cage.add(orbit)
  }
  judge.add(eye, cage)
  scene.add(judge)

  const lanes = small ? 7 : 11, per = small ? 150 : 156, count = lanes*per
  const quad = new PlaneGeometry(1, 1)
  const geo = new InstancedBufferGeometry()
  geo.index = quad.index
  geo.setAttribute('position', quad.getAttribute('position'))
  geo.setAttribute('uv', quad.getAttribute('uv'))
  const seat = new Float32Array(count*4)
  for (let i = 0; i < count; i++) seat.set([(i % per)*(SPAN/per), Math.floor(i/per), Math.abs(Math.sin(i*91.7)*43758.5) % 1, 0], i*4)
  geo.setAttribute('aSeat', new InstancedBufferAttribute(seat, 4))
  const mark = new InstancedBufferAttribute(new Float32Array(count*2), 2)
  geo.setAttribute('aMark', mark)
  const stream = new Mesh(geo, streamMaterial(shared, lanes))
  stream.frustumCulled = false
  stream.renderOrder = 5
  scene.add(stream)
  const su = stream.material.uniforms

  const rainCount = small ? 160 : 420
  const drops = []
  for (let i = 0; i < rainCount; i++) {
    const x = Math.random()*30 - 15, z = Math.random()*20 - 13, y = Math.random()*14, s = 0.6 + Math.random()*0.6
    drops.push(x, y, z, s, x, y, z, -s)
  }
  const rainGeo = new BufferGeometry()
  rainGeo.setAttribute('position', new Float32BufferAttribute(drops.filter((_, i) => i % 4 < 3), 3))
  rainGeo.setAttribute('aS', new Float32BufferAttribute(drops.filter((_, i) => i % 4 === 3), 1))
  const rain = new LineSegments(rainGeo, new ShaderMaterial({
    transparent: true, depthWrite: false, blending: AdditiveBlending, uniforms: shared,
    vertexShader: 'attribute float aS; uniform float uT; varying float vA; void main(){ vec3 p = position; float s = abs(aS); p.y = mod(p.y - uT*11.*s, 14.) - 6. + step(0., aS)*.42*s; p.x += p.y*.05; vA = step(0., aS); gl_Position = projectionMatrix*viewMatrix*vec4(p, 1.); }',
    fragmentShader: 'uniform float uDay, uDim; varying float vA; void main(){ gl_FragColor = vec4(.66,.86,.88, vA*.17*(1.-uDay)*(1.-uDim*.7)); }',
  }))
  rain.frustumCulled = false
  scene.add(rain)

  const RED = new Color('#ff2b3d'), AMBER = new Color('#ffc22e')
  function write(text, result) {
    const { index, risk, chars } = glyphsOf(text || IDLE, result, count)
    for (let i = 0; i < count; i++) { mark.array[i*2] = index[i]; mark.array[i*2 + 1] = risk[i] }
    mark.needsUpdate = true
    su.uMap.value?.dispose()
    su.uMap.value = atlas(chars)
  }

  const now = { pos: new Vector3(...VIEWS.home[0]).add(new Vector3(-6, 2, 9)), tgt: new Vector3(...VIEWS.home[1]), shift: 0, dim: 0 }
  const want = { pos: new Vector3(), tgt: new Vector3(), shift: 0, dim: 0 }
  const mouse = { x: 0, y: 0, sx: 0, sy: 0 }
  const hot = [0, 0, 0, 0]
  let known = 0, front = -SPAN/2, frontTo = SPAN/2 + 2, speed = 0.55, speedTo = 0.55, flow = 0
  let built = false
  let w = 1, h = 1, last = 0, raf = 0, took = 0, frames = 0, half = false, odd = false, owed = 0, alive = true

  function goto(name) {
    const v = VIEWS[name] || VIEWS.work
    want.pos.set(...v[0]); want.tgt.set(...v[1]); want.shift = v[2]; want.dim = v[3]
    // On a tall screen the same distance crops the rings, so step back.
    const back = w < h ? 1.5 : 1
    want.pos.sub(want.tgt).multiplyScalar(back).add(want.tgt)
  }

  function size() {
    w = window.innerWidth
    h = window.innerHeight
    renderer.setPixelRatio(ratio)
    renderer.setSize(w, h, false)
    camera.aspect = w/h
    su.uTall.value = w < 900 ? 1 : 0
    goto(stage.state.view)
    if (built && !stage.state.motion) settle()
  }

  function colours() {
    const day = stage.state.day
    su.uInk.value.set(day ? '#2f5558' : '#a3cccd')
    su.uCalm.value.set(day ? '#1a6a22' : '#86f0a4')
  }

  function verdict() {
    const { result, text } = stage.state
    write(text, result)
    const at = caughtBy(result)
    su.uGate.value = at < 0 ? 99 : at > 2 ? 4.4 : (at - 1)*GAP
    const hue = result?.action === 'block' ? RED : AMBER
    su.uHue.value.copy(hue)
    mats.forEach((m) => m.uniforms.uHue.value.copy(hue))
    hot.fill(0)
    if (at >= 0) hot[at] = 1
    speedTo = 0.75
  }

  function draw(t, dt) {
    const calm = 1 - Math.exp(-dt*2.6), quick = 1 - Math.exp(-dt*5)
    now.pos.lerp(want.pos, calm); now.tgt.lerp(want.tgt, calm)
    now.shift += (want.shift - now.shift)*calm
    shared.uDim.value += (want.dim - shared.uDim.value)*calm
    shared.uDay.value += ((stage.state.day ? 1 : 0) - shared.uDay.value)*calm
    mouse.sx += (mouse.x - mouse.sx)*calm; mouse.sy += (mouse.y - mouse.sy)*calm
    camera.position.copy(now.pos)
    camera.position.x += mouse.sx*0.7; camera.position.y -= mouse.sy*0.45
    camera.lookAt(now.tgt)
    if (w >= 900) camera.setViewOffset(w, h, -now.shift*w, 0, w, h)
    else camera.setViewOffset(w, h, 0, Math.abs(now.shift)*h*0.9, w, h)
    camera.updateProjectionMatrix()
    sky.position.copy(camera.position)

    shared.uT.value = t
    speed += (speedTo - speed)*calm
    flow = (flow + speed*dt) % SPAN
    su.uFlow.value = flow
    front += (frontTo - front)*(1 - Math.exp(-dt*1.7))
    su.uFront.value = front
    known += ((stage.state.result ? 1 : 0) - known)*quick
    su.uKnown.value = known
    su.uFade.value = 1 - shared.uDim.value*1.35 // where the page is for reading, the letters step back
    prism.rotation.x = t*0.09
    rings[1].rotation.x = -t*0.14
    wording.rotation.set(Math.sin(t*0.31)*0.10, Math.PI/2 + Math.sin(t*0.23)*0.22, 0)
    meaning.rotation.set(Math.cos(t*0.27)*0.14, Math.PI/2 - Math.sin(t*0.29)*0.26, 0)
    judge.position.set(6.4 + Math.sin(t*0.2)*0.25, 2.3 + Math.sin(t*0.45)*0.14, -1.4)
    cage.rotation.set(t*0.13, t*0.17, 0)
    mats.forEach((m, i) => {
      const breathe = 0.72 + Math.sin(t*2.2)*0.14
      m.uniforms.uHot.value += (hot[i]*breathe - m.uniforms.uHot.value)*quick
      m.uniforms.uFocus.value += ((stage.state.focus === i ? 1 : 0) - m.uniforms.uFocus.value)*quick
    })
    renderer.render(scene, camera)
  }

  function settle() { // no motion wanted: jump to the end state and draw one picture
    now.pos.copy(want.pos); now.tgt.copy(want.tgt); now.shift = want.shift
    shared.uDim.value = want.dim; shared.uDay.value = stage.state.day ? 1 : 0
    front = frontTo; known = stage.state.result ? 1 : 0
    draw(4, 10)
  }

  function loop(ms) {
    if (!alive) return
    raf = requestAnimationFrame(loop)
    const dt = Math.min(0.25, (ms - last)/1000 || 0.016)
    const real = ms - last
    last = ms
    // Still too much at the lowest sharpness: draw every second time, so the page itself stays smooth.
    odd = !odd
    if (half && odd) { owed = dt; return }
    draw(ms/1000, dt + owed)
    owed = 0
    // If this device cannot keep up, lower the sharpness of the scene, never the page.
    if (half || real > 400 || ++frames < 10) return
    took += real
    if (frames < 34) return
    const each = took/25
    took = frames = 0
    if (each < 21) return
    if (ratio > 0.75) { ratio = Math.max(0.75, ratio*Math.min(0.85, Math.max(0.6, Math.sqrt(16/each)))); renderer.setPixelRatio(ratio); renderer.setSize(w, h, false) } else half = true
  }
  const start = () => { cancelAnimationFrame(raf); if (!built) return; if (stage.state.motion && !document.hidden) { last = performance.now(); raf = requestAnimationFrame(loop) } else if (!document.hidden) settle() }

  const off = stage.on((patch) => {
    if ('view' in patch) goto(patch.view)
    if ('day' in patch) colours()
    if ('scan' in patch) { write(patch.text, null); front = -SPAN/2; known = 0; hot.fill(0); su.uGate.value = 99; speedTo = 3.2 }
    else if ('result' in patch) { if (patch.result) verdict(); else { write(stage.state.text, null); hot.fill(0); speedTo = 0.55 } }
    if ('motion' in patch) start()
    else if (built && !stage.state.motion) settle()
  })
  const move = (ev) => { mouse.x = ev.clientX/w*2 - 1; mouse.y = ev.clientY/h*2 - 1 }
  window.addEventListener('resize', size)
  window.addEventListener('pointermove', move, { passive: true })
  document.addEventListener('visibilitychange', start)

  colours()
  stage.state.result ? verdict() : write(stage.state.text, null)
  size()
  // Build the shaders in the background, so the page stays smooth while they compile.
  const open = () => { if (!alive || built) return; built = true; start(); onReady() }
  renderer.compileAsync(scene, camera).then(open, open)
  document.fonts?.ready.then(() => alive && (stage.state.result ? verdict() : write(stage.state.text, null)))

  return () => {
    alive = false
    cancelAnimationFrame(raf)
    off()
    window.removeEventListener('resize', size)
    window.removeEventListener('pointermove', move)
    document.removeEventListener('visibilitychange', start)
    scene.traverse((o) => { o.geometry?.dispose(); o.material?.dispose?.() })
    su.uMap.value?.dispose()
    renderer.dispose()
  }
}
