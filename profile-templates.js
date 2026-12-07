// ============================================================
// Profile template catalog. One source of truth for the VA profile
// "skin" marketplace. Used by:
//   - server.js   (GET /api/profile-templates, checkout, select, slug render)
//   - template-picker.html (the gallery)
//   - templates/*.html (each file reads its own entry via GET /api/profile-templates)
//
// Pricing model: every premium template is unlocked individually for a
// one-time ₱500 fee via PayMongo Checkout. Free templates are always
// usable. Default template id for new signups is `classic`.
// ============================================================

const PREMIUM_PRICE_CENTAVOS = 50000; // ₱500.00 per premium template

const TEMPLATES = {
  // ---------- FREE (7) ----------
  classic: {
    tier: 'free',
    name: 'Classic',
    tagline: 'The familiar, trust-first layout.',
    description: 'A warm, dependable layout with a clear hero, highlighted services, and a wide testimonials strip. Safe choice for every niche.',
    palette: ['#1e40af', '#f8fafc', '#0f172a'],
    file: 'templates/classic.html',
  },
  minimal: {
    tier: 'free',
    name: 'Minimal',
    tagline: 'Whitespace, serif headings, zero noise.',
    description: 'Editorial-minimalist: oversized serif headline, generous margins, single-column reading flow. Ideal for writers and strategists.',
    palette: ['#0a0a0a', '#ffffff', '#737373'],
    file: 'templates/minimal.html',
  },
  cards: {
    tier: 'free',
    name: 'Cards',
    tagline: 'Modular, scannable, product-style.',
    description: 'A grid of elevated cards for every section. Reads like a dashboard — great for ops VAs and multi-skill generalists.',
    palette: ['#2563eb', '#eff6ff', '#1e3a8a'],
    file: 'templates/cards.html',
  },
  timeline: {
    tier: 'free',
    name: 'Timeline',
    tagline: 'Your career as a vertical journey.',
    description: 'Centered vertical timeline that makes long work histories tell a story. Perfect for experienced VAs.',
    palette: ['#0891b2', '#ecfeff', '#164e63'],
    file: 'templates/timeline.html',
  },
  sidebar: {
    tier: 'free',
    name: 'Sidebar',
    tagline: 'Sticky left rail, scrollable right.',
    description: 'Classic SaaS-style two-column layout. Sticky identity sidebar, scrolling sections on the right. Dense and professional.',
    palette: ['#4f46e5', '#eef2ff', '#312e81'],
    file: 'templates/sidebar.html',
  },
  centered: {
    tier: 'free',
    name: 'Centered',
    tagline: 'A narrow, focused reading column.',
    description: 'Everything flows down a single centered column. Mobile-first, blog-style, extremely scannable.',
    palette: ['#059669', '#ecfdf5', '#064e3b'],
    file: 'templates/centered.html',
  },
  compact: {
    tier: 'free',
    name: 'Compact',
    tagline: 'Information dense, resume-style.',
    description: 'Fits an entire profile in one scroll. Small type, tight spacing, close to a printable one-pager. Clients who skim love it.',
    palette: ['#334155', '#f1f5f9', '#0f172a'],
    file: 'templates/compact.html',
  },

  // ---------- PREMIUM (30) — ₱500 each ----------
  aurora: {
    tier: 'premium',
    name: 'Aurora',
    tagline: 'Gradient glass, aurora-lit hero.',
    description: 'A radiant animated gradient hero with glassmorphism cards. Modern, cinematic, built for creative VAs.',
    palette: ['#8b5cf6', '#06b6d4', '#ec4899'],
    file: 'templates/aurora.html',
  },
  monolith: {
    tier: 'premium',
    name: 'Monolith',
    tagline: 'Brutalist editorial. Massive type.',
    description: 'Oversized display type, hard grid lines, high contrast. Reads like a design magazine cover.',
    palette: ['#000000', '#ffffff', '#f97316'],
    file: 'templates/monolith.html',
  },
  studio: {
    tier: 'premium',
    name: 'Studio',
    tagline: 'Dark creative portfolio.',
    description: 'Warm dark canvas with a single accent color. Portfolio-first layout for designers and video editors.',
    palette: ['#0c0a09', '#f5f5f4', '#eab308'],
    file: 'templates/studio.html',
  },
  atelier: {
    tier: 'premium',
    name: 'Atelier',
    tagline: 'Fashion-magazine editorial layout.',
    description: 'Serif display, asymmetric grids, full-bleed imagery. Elegant and refined for lifestyle and brand VAs.',
    palette: ['#78350f', '#fef3c7', '#1c1917'],
    file: 'templates/atelier.html',
  },
  citrus: {
    tier: 'premium',
    name: 'Citrus',
    tagline: 'Warm, playful, approachable.',
    description: 'Rounded corners, sunny accents, friendly micro-copy. Perfect for customer-facing VAs and community managers.',
    palette: ['#f59e0b', '#fff7ed', '#9a3412'],
    file: 'templates/citrus.html',
  },
  cobalt: {
    tier: 'premium',
    name: 'Cobalt',
    tagline: 'Corporate-trust blues, enterprise-ready.',
    description: 'Enterprise-polish palette and typography. The right fit for executive assistants and finance VAs.',
    palette: ['#1e3a8a', '#eff6ff', '#0f172a'],
    file: 'templates/cobalt.html',
  },
  parallax: {
    tier: 'premium',
    name: 'Parallax',
    tagline: 'Scroll-driven storytelling.',
    description: 'Each section crossfades in on scroll. Immersive and cinematic — your profile becomes a landing page.',
    palette: ['#1e293b', '#f8fafc', '#38bdf8'],
    file: 'templates/parallax.html',
  },
  split: {
    tier: 'premium',
    name: 'Split',
    tagline: 'Horizontal split-screen hero.',
    description: 'Two-column full-screen layout with color-block hero. Bold, modern, distinctive.',
    palette: ['#111827', '#f3f4f6', '#ef4444'],
    file: 'templates/split.html',
  },
  terminal: {
    tier: 'premium',
    name: 'Terminal',
    tagline: 'Monospaced developer vibes.',
    description: 'Hacker-style terminal aesthetic with monospaced type and command-prompt flourishes. For tech-leaning VAs.',
    palette: ['#0a0a0a', '#22c55e', '#e4e4e7'],
    file: 'templates/terminal.html',
  },
  gallery: {
    tier: 'premium',
    name: 'Gallery',
    tagline: 'Image-first masonry showcase.',
    description: 'Portfolio pieces take center stage in a tight masonry grid. For visual creators and photographers.',
    palette: ['#18181b', '#fafafa', '#a855f7'],
    file: 'templates/gallery.html',
  },
  pulse: {
    tier: 'premium',
    name: 'Pulse',
    tagline: 'Animated-gradient energy.',
    description: 'A living, breathing gradient hero that pulses softly. Attention-grabbing without being loud.',
    palette: ['#db2777', '#7c3aed', '#2563eb'],
    file: 'templates/pulse.html',
  },
  neomorph: {
    tier: 'premium',
    name: 'Neomorph',
    tagline: 'Soft, tactile neomorphism.',
    description: 'Puffed shadows and inset highlights. Looks physical, like buttons you want to press.',
    palette: ['#e0e5ec', '#a3b1c6', '#2a4365'],
    file: 'templates/neomorph.html',
  },
  magazine: {
    tier: 'premium',
    name: 'Magazine',
    tagline: 'Multi-column editorial print.',
    description: 'Narrow columns, drop caps, callout pull-quotes. Reads like a glossy feature profile.',
    palette: ['#450a0a', '#fef2f2', '#1c1917'],
    file: 'templates/magazine.html',
  },
  noir: {
    tier: 'premium',
    name: 'Noir',
    tagline: 'Pitch-black, laser-focused.',
    description: 'Deep black backgrounds with precise white type and gold accents. Serious, luxurious, understated.',
    palette: ['#000000', '#fafaf9', '#d4a574'],
    file: 'templates/noir.html',
  },
  bauhaus: {
    tier: 'premium',
    name: 'Bauhaus',
    tagline: 'Geometric primaries, grid-first.',
    description: 'Red, yellow, blue, and black in strict geometric blocks. Playful homage to a design classic.',
    palette: ['#dc2626', '#eab308', '#2563eb'],
    file: 'templates/bauhaus.html',
  },
  scribe: {
    tier: 'premium',
    name: 'Scribe',
    tagline: 'Book-style serif reading.',
    description: 'Long-form, serif-heavy layout that feels like opening a hardcover. Slow, confident, writerly.',
    palette: ['#3f2b17', '#fdf6e3', '#8b6914'],
    file: 'templates/scribe.html',
  },
  kinetic: {
    tier: 'premium',
    name: 'Kinetic',
    tagline: 'Micro-interactions everywhere.',
    description: 'Every element arrives with motion. Hover, scroll, focus — all alive. For personality-forward VAs.',
    palette: ['#be123c', '#fff1f2', '#0f172a'],
    file: 'templates/kinetic.html',
  },
  grid: {
    tier: 'premium',
    name: 'Grid',
    tagline: 'Strict asymmetric grid.',
    description: 'A rigorous 12-column grid. Everything aligns. Architectural, refined, Swiss-poster clean.',
    palette: ['#171717', '#fafafa', '#ec4899'],
    file: 'templates/grid.html',
  },
  organic: {
    tier: 'premium',
    name: 'Organic',
    tagline: 'Soft blobs and curves.',
    description: 'Hand-drawn SVG blobs, soft curves, pastel washes. Approachable and human.',
    palette: ['#7c3aed', '#faf5ff', '#86efac'],
    file: 'templates/organic.html',
  },
  neon: {
    tier: 'premium',
    name: 'Neon',
    tagline: 'Cyberpunk glow aesthetic.',
    description: 'Dark background with neon-glow accents. Bold and futuristic, for tech, crypto, and gaming VAs.',
    palette: ['#0f0f23', '#22d3ee', '#f472b6'],
    file: 'templates/neon.html',
  },
  pastel: {
    tier: 'premium',
    name: 'Pastel',
    tagline: 'Soft, calm, uplifting.',
    description: 'A soothing pastel palette with rounded forms and generous whitespace. Great for wellness and lifestyle brands.',
    palette: ['#fbcfe8', '#bae6fd', '#fef3c7'],
    file: 'templates/pastel.html',
  },
  orbit: {
    tier: 'premium',
    name: 'Orbit',
    tagline: 'Radial, circular motifs.',
    description: 'Avatar sits at the center; sections radiate outward. Different, memorable, modern.',
    palette: ['#0c4a6e', '#e0f2fe', '#f59e0b'],
    file: 'templates/orbit.html',
  },
  paper: {
    tier: 'premium',
    name: 'Paper',
    tagline: 'Printed brochure, folded card.',
    description: 'Cream background, subtle paper texture, folded card metaphors. Tactile and nostalgic.',
    palette: ['#78350f', '#fef3c7', '#422006'],
    file: 'templates/paper.html',
  },
  sketch: {
    tier: 'premium',
    name: 'Sketch',
    tagline: 'Hand-drawn notebook look.',
    description: 'Looks hand-sketched — rough borders, handwritten accents, doodle underlines. Warm and personal.',
    palette: ['#1e293b', '#fefce8', '#f43f5e'],
    file: 'templates/sketch.html',
  },
  arcade: {
    tier: 'premium',
    name: 'Arcade',
    tagline: 'Retro-gaming, pixel energy.',
    description: 'Pixel fonts, scanlines, and 8-bit color blocks. Playful and nostalgic, with modern polish.',
    palette: ['#1e1b4b', '#fde047', '#ec4899'],
    file: 'templates/arcade.html',
  },
  luxe: {
    tier: 'premium',
    name: 'Luxe',
    tagline: 'Dark, gold, luxurious.',
    description: 'Jet-black with satin gold accents. Refined and premium — a profile that reads like a brand.',
    palette: ['#0a0a0a', '#eab308', '#fafafa'],
    file: 'templates/luxe.html',
  },
  kyoto: {
    tier: 'premium',
    name: 'Kyoto',
    tagline: 'Minimal Japanese sensibility.',
    description: 'Sparse layouts, deep vertical rhythm, a single wash of color. Calm, precise, deliberate.',
    palette: ['#881337', '#fff1f2', '#1c1917'],
    file: 'templates/kyoto.html',
  },
  loft: {
    tier: 'premium',
    name: 'Loft',
    tagline: 'Industrial concrete textures.',
    description: 'Concrete grays, exposed-pipe metaphors, bold architectural type. For agency-polished VAs.',
    palette: ['#44403c', '#e7e5e4', '#f59e0b'],
    file: 'templates/loft.html',
  },
  sunset: {
    tier: 'premium',
    name: 'Sunset',
    tagline: 'Warm orange-to-pink gradient.',
    description: 'Golden-hour gradients throughout. Hopeful and energetic, great for coaches and creators.',
    palette: ['#f97316', '#ec4899', '#fbbf24'],
    file: 'templates/sunset.html',
  },
  slate: {
    tier: 'premium',
    name: 'Slate',
    tagline: 'Muted, dark, professional.',
    description: 'Slate greys with a single cool accent. Unflashy, confident, enterprise-grade.',
    palette: ['#1e293b', '#334155', '#38bdf8'],
    file: 'templates/slate.html',
  },
};

const DEFAULT_TEMPLATE_ID = 'classic';

function get(id) {
  return TEMPLATES[id] || null;
}

function exists(id) {
  return Object.prototype.hasOwnProperty.call(TEMPLATES, id);
}

function isFree(id) {
  const t = TEMPLATES[id];
  return !!(t && t.tier === 'free');
}

function isPremium(id) {
  const t = TEMPLATES[id];
  return !!(t && t.tier === 'premium');
}

function priceCentavos(id) {
  if (isPremium(id)) return PREMIUM_PRICE_CENTAVOS;
  return 0;
}

// Public JSON view — strips `file` (server-only path) and adds pricing.
function publicCatalog() {
  const out = {};
  for (const [id, t] of Object.entries(TEMPLATES)) {
    out[id] = {
      id,
      tier: t.tier,
      name: t.name,
      tagline: t.tagline,
      description: t.description,
      palette: t.palette.slice(),
      priceCentavos: t.tier === 'premium' ? PREMIUM_PRICE_CENTAVOS : 0,
      pricePhp: t.tier === 'premium' ? PREMIUM_PRICE_CENTAVOS / 100 : 0,
      currency: 'PHP',
    };
  }
  return out;
}

function fileFor(id) {
  const t = TEMPLATES[id];
  return t ? t.file : null;
}

module.exports = {
  TEMPLATES,
  DEFAULT_TEMPLATE_ID,
  PREMIUM_PRICE_CENTAVOS,
  get,
  exists,
  isFree,
  isPremium,
  priceCentavos,
  publicCatalog,
  fileFor,
};
