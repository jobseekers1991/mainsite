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

  // ---------- PREMIUM — ₱500 each ----------
  boutique: {
    tier: 'premium',
    name: 'Boutique',
    tagline: 'Minimal consultant editorial.',
    description: 'Cream canvas, teal accents, oversized sans headings, and numbered sections. A confident, high-end consultant look — plenty of whitespace, no decoration for its own sake. Great for VAs selling expertise over hours.',
    palette: ['#1A5F5F', '#F9F7F4', '#2D2D2D'],
    file: 'templates/boutique.html',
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
