// ============================================================
// Plan catalog. Single source of truth for subscription tiers, prices,
// platform-fee rates, and per-plan limits. Used by:
//   - server.js (checkout, webhook settlement, limit enforcement)
//   - upgrade.html / pricing.html (via GET /api/plans)
// Prices are stored in both USD (marketing) and PHP centavos (what we
// actually charge via PayMongo). Keep phpCentavos tight; FX drift causes
// small USD mismatches but the PHP number is the truth.
// ============================================================

const PLANS = {
  // --- VA ---
  va_basic: {
    role: 'va',
    tier: 'free',
    name: 'Basic',
    usd: 0,
    phpCentavos: 0,
    platformFeePercent: 10,
    limits: { monthlyApplications: 5, featured: false, prioritySearch: false, topPlacement: false },
  },
  va_pro: {
    role: 'va',
    tier: 'paid',
    name: 'Pro',
    usd: 9.99,
    phpCentavos: 59900, // ₱599.00
    platformFeePercent: 5,
    limits: { monthlyApplications: Infinity, featured: true, prioritySearch: true, topPlacement: false },
  },
  va_premium: {
    role: 'va',
    tier: 'paid',
    name: 'Premium',
    usd: 24.99,
    phpCentavos: 139900, // ₱1,399.00
    platformFeePercent: 3,
    limits: { monthlyApplications: Infinity, featured: true, prioritySearch: true, topPlacement: true },
  },

  // --- Client ---
  client_starter: {
    role: 'client',
    tier: 'free',
    name: 'Starter',
    usd: 0,
    phpCentavos: 0,
    platformFeePercent: 10,
    limits: { activeJobs: 3, messageableVas: 5, featuredPostsPerMonth: 0, priorityMatch: false },
  },
  client_pro: {
    role: 'client',
    tier: 'paid',
    name: 'Professional',
    usd: 49,
    phpCentavos: 289900, // ₱2,899.00
    platformFeePercent: 7,
    limits: { activeJobs: Infinity, messageableVas: Infinity, featuredPostsPerMonth: 3, priorityMatch: true },
  },
  client_enterprise: {
    // Not self-serve. Upgrade flow redirects to /contact for this tier.
    role: 'client',
    tier: 'contact',
    name: 'Enterprise',
    usd: 149,
    phpCentavos: null,
    platformFeePercent: 5,
    limits: { activeJobs: Infinity, messageableVas: Infinity, featuredPostsPerMonth: Infinity, priorityMatch: true, accountManager: true },
  },
};

function getPlan(planId) {
  return PLANS[planId] || null;
}

function defaultPlanIdFor(role) {
  if (role === 'client') return 'client_starter';
  if (role === 'va')     return 'va_basic';
  return null;
}

function isPaidPlan(planId) {
  const p = PLANS[planId];
  return !!(p && p.tier === 'paid');
}

// Infinity doesn't survive JSON — expose as null so the client treats it
// as "no limit".
function jsonSafeLimits(limits) {
  const out = {};
  for (const [k, v] of Object.entries(limits || {})) {
    out[k] = (v === Infinity) ? null : v;
  }
  return out;
}

function catalog() {
  const out = {};
  for (const [id, p] of Object.entries(PLANS)) {
    out[id] = {
      id,
      role: p.role,
      tier: p.tier,
      name: p.name,
      usd: p.usd,
      phpCentavos: p.phpCentavos,
      php: p.phpCentavos == null ? null : p.phpCentavos / 100,
      platformFeePercent: p.platformFeePercent,
      limits: jsonSafeLimits(p.limits),
    };
  }
  return out;
}

module.exports = { PLANS, getPlan, defaultPlanIdFor, isPaidPlan, catalog };
