/*
 * Shared VA-profile renderer. Every /templates/*.html file includes this
 * and then calls:
 *
 *   JobseekersProfile.init({ render: function(data){...} })
 *
 * The init() helper figures out the slug from location.pathname, fetches
 * /api/vas/:slug (+ /api/reviews), and hands the merged data object to
 * the template's render() function. Templates are then free to lay out
 * the page however they want — the data shape is the single contract
 * between this script and 37 different designs.
 *
 * Templates don't have to render everything; the whole profile shape
 * is normalized so every array is guaranteed to exist (may be empty).
 */
(function(){
  'use strict';

  function escapeHtml(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function(c){
      return ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'})[c];
    });
  }

  function initials(name) {
    var parts = String(name || '').trim().split(/\s+/).slice(0, 2);
    return parts.map(function(p){ return p[0] || ''; }).join('').toUpperCase() || '?';
  }

  function nameHue(s) {
    var h = 0;
    s = String(s || '');
    for (var i = 0; i < s.length; i++) h = (h * 31 + s.charCodeAt(i)) >>> 0;
    return h % 360;
  }

  function dateYear(s) {
    if (!s) return '';
    if (/present/i.test(s)) return 'Present';
    var m = String(s).match(/\d{4}/);
    return m ? m[0] : String(s);
  }

  function formatMonth(s) {
    if (!s) return '';
    var d = new Date(s);
    if (!isNaN(d.getTime())) {
      return d.toLocaleDateString('en-US', { month: 'short', year: 'numeric' });
    }
    return s;
  }

  function slugFromLocation() {
    // /<slug> on real accounts, /?slug=X on some entry points. Pull both.
    var q = new URLSearchParams(location.search);
    var qSlug = q.get('slug');
    if (qSlug) return qSlug.toLowerCase();
    var seg = location.pathname.replace(/^\/+|\/+$/g, '');
    return seg.toLowerCase();
  }

  function normalizeVa(v) {
    if (!v || typeof v !== 'object') return null;
    var norm = Object.assign({}, v);
    norm.name       = v.name || '';
    norm.firstName  = v.firstName || (v.name || '').split(' ')[0] || '';
    norm.title      = v.title || 'Virtual Assistant';
    norm.tagline    = v.tagline || '';
    norm.city       = v.city || '';
    norm.state      = v.state || '';
    norm.skills     = Array.isArray(v.skills) ? v.skills : [];
    norm.certs      = Array.isArray(v.certs) ? v.certs : [];
    norm.tools      = Array.isArray(v.tools) ? v.tools : [];
    norm.languages  = Array.isArray(v.languages) ? v.languages : [];
    norm.experience = Array.isArray(v.experience) ? v.experience : [];
    norm.education  = Array.isArray(v.education)  ? v.education  : [];
    norm.portfolio  = Array.isArray(v.portfolio)  ? v.portfolio  : [];
    norm.testimonials = Array.isArray(v.testimonials) ? v.testimonials : [];
    norm.services   = Array.isArray(v.services) ? v.services : [];
    norm.preferences = v.preferences && typeof v.preferences === 'object' ? v.preferences : {};
    // Socials: tolerate either the flat [{url, icon, label?, key?}] shape the
    // server now sends, or legacy {linkedin:'...', github:'...'} objects from
    // directory profiles. Drop entries with no URL so renderers can safely
    // assume every item has an href.
    norm.socials = (function () {
      var src = v.socials;
      if (Array.isArray(src)) {
        return src.filter(function(s){ return s && s.url; });
      }
      if (src && typeof src === 'object') {
        var ICON = {
          linkedin:'fab fa-linkedin-in', github:'fab fa-github', instagram:'fab fa-instagram',
          whatsapp:'fab fa-whatsapp', website:'fas fa-globe', onlinejobs:'fas fa-briefcase',
          twitter:'fab fa-x-twitter', facebook:'fab fa-facebook-f', youtube:'fab fa-youtube',
          behance:'fab fa-behance', dribbble:'fab fa-dribbble',
        };
        return Object.keys(src).filter(function(k){ return src[k]; }).map(function(k){
          var url = String(src[k]);
          if (k === 'whatsapp' && !/^https?:/i.test(url)) url = 'https://wa.me/' + url.replace(/[^0-9]/g, '');
          return { key: k, url: url, icon: ICON[k] || 'fas fa-link', label: k.charAt(0).toUpperCase() + k.slice(1) };
        });
      }
      return [];
    })();
    norm.reviews    = { count: 0, average: null, list: [] };
    norm.hireCount  = Number(v.hireCount || 0);
    norm.verified   = !!v.verified;
    norm.academyCertified = !!v.academyCertified;
    norm.brownoutVerified = !!v.brownoutVerified;
    return norm;
  }

  function buildAbout(v) {
    if (v.tagline) return v.tagline;
    var skillList = (v.skills || []).slice(0, 5);
    var skillPhrase = skillList.length
      ? skillList.slice(0, -1).join(', ') + (skillList.length > 1 ? ' and ' : '') + skillList.slice(-1)
      : '';
    var loc = [v.city, v.state].filter(Boolean).join(', ') || 'the Philippines';
    var base = (v.firstName || 'This VA') + ' is a ' + (v.title || 'Virtual Assistant') + ' based in ' + loc + '.';
    var skills = skillPhrase ? ' Their listed strengths include ' + skillPhrase + '.' : '';
    var close = ' Available for remote work with clients worldwide.';
    return base + skills + close;
  }

  function avatarUrl(v) {
    if (v.hasAvatar && v.accountId) return '/api/avatar/' + encodeURIComponent(v.accountId);
    return null;
  }

  function stars(n) {
    n = Number(n) || 0;
    var full = Math.floor(n);
    var half = n - full >= 0.5 ? 1 : 0;
    var empty = 5 - full - half;
    return '★'.repeat(full) + (half ? '½' : '') + '☆'.repeat(empty);
  }

  // ------- section renderers (return HTML strings) -------
  // Templates can call these for "default" rendering and still wrap the
  // HTML in their own containers. Nothing here applies CSS classes
  // beyond generic BEM-ish markers so each template can style freely.

  function renderSkills(v) {
    if (!v.skills.length) return '';
    return v.skills.map(function(s){ return '<span data-skill>' + escapeHtml(s) + '</span>'; }).join('');
  }

  function renderTools(v) {
    if (!v.tools.length) return '';
    return v.tools.map(function(s){ return '<span data-tool>' + escapeHtml(s) + '</span>'; }).join('');
  }

  function renderLanguages(v) {
    if (!v.languages.length) return '';
    return v.languages.map(function(l){
      return '<li data-lang><strong>' + escapeHtml(l.name) + '</strong>'
        + (l.level ? ' <span>' + escapeHtml(l.level) + '</span>' : '') + '</li>';
    }).join('');
  }

  function renderExperience(v) {
    if (!v.experience.length) return '';
    return v.experience.map(function(e){
      var role = e.role || e.title || '';
      var company = e.company || '';
      var start = formatMonth(e.startDate);
      var end = e.current ? 'Present' : (formatMonth(e.endDate) || dateYear(e.endDate));
      var period = [start, end].filter(Boolean).join(' – ');
      // Compact "Full-time · Remote" strip when the fields are set.
      var typeLoc = [e.type, e.location].filter(Boolean).join(' · ');
      var body = e.content || e.description || '';
      return '' +
        '<article data-exp>' +
          '<header>' +
            '<h4>' + escapeHtml(role) + '</h4>' +
            (company ? '<p data-company>' + escapeHtml(company) + '</p>' : '') +
            (period ? '<p data-period>' + escapeHtml(period) + '</p>' : '') +
            (typeLoc ? '<p data-exp-sub>' + escapeHtml(typeLoc) + '</p>' : '') +
          '</header>' +
          (body ? '<p data-exp-body>' + escapeHtml(body) + '</p>' : '') +
        '</article>';
    }).join('');
  }

  // Render the socials array as a row of icon links. Templates style
  // `data-social` and its `data-social-icon` / `data-social-label` children.
  function renderSocials(v) {
    if (!v.socials || !v.socials.length) return '';
    return v.socials.map(function(s){
      var safe = /^(https?:|mailto:|skype:)/i.test(s.url) ? s.url : '#';
      return '<a data-social href="' + escapeHtml(safe) + '" target="_blank" rel="noopener noreferrer" aria-label="' + escapeHtml(s.label || s.key || 'Link') + '">' +
        '<i class="' + escapeHtml(s.icon || 'fas fa-link') + '" aria-hidden="true" data-social-icon></i>' +
        '<span data-social-label>' + escapeHtml(s.label || s.key || '') + '</span>' +
      '</a>';
    }).join('');
  }

  // Compact list of certificate titles. Each wrapped so templates can
  // style per-cert decoration (checkmark, ribbon, etc.).
  function renderCerts(v) {
    if (!v.certs || !v.certs.length) return '';
    return v.certs.map(function(c){
      return '<li data-cert>' + escapeHtml(c) + '</li>';
    }).join('');
  }

  function renderEducation(v) {
    if (!v.education.length) return '';
    return v.education.map(function(e){
      var degree = e.degree || '';
      var school = e.school || '';
      var year = e.year ? dateYear(e.year) : '';
      return '' +
        '<article data-edu>' +
          '<h4>' + escapeHtml(school) + '</h4>' +
          (degree ? '<p data-degree>' + escapeHtml(degree) + '</p>' : '') +
          (year ? '<p data-period>' + escapeHtml(year) + '</p>' : '') +
        '</article>';
    }).join('');
  }

  function renderPortfolio(v, opts) {
    if (!v.portfolio.length) return '';
    opts = opts || {};
    var showImages = opts.images !== false;
    return v.portfolio.map(function(p){
      var isImage = showImages && p.fileUrl && (!p.fileMime || /^image\//.test(p.fileMime || ''));
      var thumb = isImage
        ? '<figure data-portfolio-img><img src="' + escapeHtml(p.fileUrl) + '" alt="" loading="lazy" /></figure>'
        : '';
      var meta = [];
      if (p.role)        meta.push('<span>' + escapeHtml(p.role) + '</span>');
      if (p.category)    meta.push('<span>' + escapeHtml(p.category) + '</span>');
      if (p.completedOn) meta.push('<span>' + escapeHtml(p.completedOn) + '</span>');
      var skills = Array.isArray(p.skillsUsed) && p.skillsUsed.length
        ? '<ul data-portfolio-skills>' + p.skillsUsed.map(function(s){ return '<li>' + escapeHtml(s) + '</li>'; }).join('') + '</ul>'
        : '';
      var link = p.linkUrl
        ? '<a href="' + escapeHtml(p.linkUrl) + '" target="_blank" rel="noopener noreferrer" data-portfolio-link>Open <span aria-hidden="true">↗</span></a>'
        : '';
      return '' +
        '<article data-portfolio-item>' +
          thumb +
          '<div data-portfolio-body>' +
            '<h4>' + escapeHtml(p.title || 'Untitled') + '</h4>' +
            (meta.length ? '<p data-portfolio-meta>' + meta.join(' · ') + '</p>' : '') +
            (p.description ? '<p data-portfolio-desc>' + escapeHtml(p.description) + '</p>' : '') +
            skills +
            link +
          '</div>' +
        '</article>';
    }).join('');
  }

  function renderBadges(v) {
    var out = [];
    if (v.verified || !v.accountId) out.push('<span data-badge="verified">Email verified</span>');
    if (v.academyCertified)         out.push('<span data-badge="academy">Academy certified</span>');
    if (v.certs && v.certs.length && !v.academyCertified) out.push('<span data-badge="cert">Certified</span>');
    if (v.brownoutVerified)         out.push('<span data-badge="brownout">Brownout-ready</span>');
    if (v.featured)                 out.push('<span data-badge="featured">Featured</span>');
    if (v.hireCount > 0)            out.push('<span data-badge="hires">' + v.hireCount + ' hire' + (v.hireCount === 1 ? '' : 's') + '</span>');
    if (v.reviewAverage != null && v.reviewCount > 0) {
      out.push('<span data-badge="rating">' + v.reviewAverage.toFixed(1) + ' · ' + v.reviewCount + ' review' + (v.reviewCount === 1 ? '' : 's') + '</span>');
    }
    return out.join('');
  }

  function renderReviews(v) {
    if (!v.reviews || !v.reviews.list.length) return '';
    return v.reviews.list.map(function(r){
      var name = ((r.reviewerFirstName || '') + ' ' + ((r.reviewerLastName || '')[0] || '')).trim() + (r.reviewerLastName ? '.' : '');
      var body = r.body ? '<p data-review-body>' + escapeHtml(r.body) + '</p>' : '';
      var when = r.createdAt ? new Date(r.createdAt).toLocaleDateString('en-US', { month: 'short', year: 'numeric' }) : '';
      return '' +
        '<article data-review>' +
          '<header>' +
            '<strong>' + escapeHtml(name || 'Client') + '</strong>' +
            '<span data-review-stars>' + stars(r.rating) + '</span>' +
          '</header>' +
          body +
          (when ? '<footer><time>' + escapeHtml(when) + '</time></footer>' : '') +
        '</article>';
    }).join('');
  }

  // ------- hydration -------

  async function hydrate(slug) {
    var r = await fetch('/api/vas/' + encodeURIComponent(slug), { cache: 'no-store' });
    if (!r.ok) throw new Error('profile_not_found');
    var data = await r.json();
    var v = normalizeVa(data.va);
    if (!v) throw new Error('bad_shape');
    if (v.accountId) {
      try {
        var rr = await fetch('/api/reviews?subjectId=' + encodeURIComponent(v.accountId), { cache: 'no-store' });
        if (rr.ok) {
          var rd = await rr.json();
          v.reviews = {
            count: rd.count || 0,
            average: typeof rd.average === 'number' ? rd.average : null,
            list: Array.isArray(rd.reviews) ? rd.reviews : [],
          };
        }
      } catch (_e) { /* optional */ }
    }
    return v;
  }

  function renderNotFound() {
    document.body.innerHTML =
      '<div style="min-height:100vh;display:grid;place-items:center;background:#f8fafc;color:#0f172a;' +
      'font-family:system-ui,-apple-system,sans-serif;padding:2rem;text-align:center;">' +
      '<div>' +
        '<div style="font-size:4rem;line-height:1;margin-bottom:1rem;">404</div>' +
        '<p style="font-size:1.125rem;margin-bottom:1.5rem;">We couldn\'t find that profile.</p>' +
        '<a href="/find-vas" style="color:#2563eb;text-decoration:underline;">Browse all VAs</a>' +
      '</div>' +
      '</div>';
  }

  // Wire a template in one call. Each key in map points to either:
  //   { id: 'dom-id', html: '<string>' }          — set innerHTML
  //   { id: 'dom-id', text: 'string' }            — set textContent
  //   { id: 'dom-id', hideWrapId: 'card-id' }     — hide the wrapping card if html/text is empty
  // Returns nothing. Sets a `window.VA` side effect via init().
  function wire(map) {
    for (var k in map) {
      if (!Object.prototype.hasOwnProperty.call(map, k)) continue;
      var spec = map[k];
      if (!spec || !spec.id) continue;
      var el = document.getElementById(spec.id);
      if (!el) continue;
      var value = spec.html != null ? spec.html : (spec.text != null ? spec.text : '');
      var empty = value == null || value === '';
      if (spec.hideWrapId) {
        var wrap = document.getElementById(spec.hideWrapId);
        if (empty && wrap) { wrap.style.display = 'none'; continue; }
      }
      if (spec.html != null) el.innerHTML = spec.html;
      else el.textContent = spec.text || '';
    }
  }

  // Compose a {label, value} list for preferences, dropping empties.
  function prefsRows(v) {
    var p = v.preferences || {};
    var defs = [
      ['hourlyRate',   'Hourly rate'],
      ['hoursPerWeek', 'Hours / week'],
      ['availability', 'Availability'],
      ['workSchedule', 'Schedule'],
      ['timezone',     'Timezone'],
      ['responseTime', 'Response time'],
    ];
    return defs.filter(function(d){ return p[d[0]]; })
      .map(function(d){ return { label: d[1], value: p[d[0]] }; });
  }

  var api = {
    escapeHtml: escapeHtml,
    initials: initials,
    nameHue: nameHue,
    dateYear: dateYear,
    formatMonth: formatMonth,
    buildAbout: buildAbout,
    avatarUrl: avatarUrl,
    stars: stars,
    renderSkills: renderSkills,
    renderTools: renderTools,
    renderLanguages: renderLanguages,
    renderExperience: renderExperience,
    renderEducation: renderEducation,
    renderPortfolio: renderPortfolio,
    renderBadges: renderBadges,
    renderReviews: renderReviews,
    renderSocials: renderSocials,
    renderCerts: renderCerts,
    wire: wire,
    prefsRows: prefsRows,
    init: function(opts) {
      opts = opts || {};
      var slug = opts.slug || slugFromLocation();
      if (!slug) { renderNotFound(); return; }
      hydrate(slug).then(function(v){
        window.VA = v;
        try {
          if (typeof opts.render === 'function') opts.render(v);
          document.title = (v.name || 'Profile') + ' — ' + (v.title || 'Virtual Assistant') + ' | Jobseekers.ph';
        } catch (err) {
          console.error('[template render]', err);
        }
      }).catch(function(err){
        console.warn('[template load]', err && err.message);
        renderNotFound();
      });
    },
  };

  window.JobseekersProfile = api;
})();
