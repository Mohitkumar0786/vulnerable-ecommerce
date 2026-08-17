async function loadProducts(search) {
  const url = '/api/products' + (search ? `?search=${encodeURIComponent(search)}` : '');
  const res = await fetch(url);
  const products = await res.json();
  const container = document.getElementById('products');
  if (!container) return;
  container.innerHTML = '';
  for (const p of products) {
    const card = document.createElement('div');
    card.className = 'card';
    // VULN-XSS-02 (reflected/stored rendering sink): product name/description
    // and later review comments are inserted via innerHTML with NO escaping,
    // so any stored payload (e.g. from /api/reviews) executes in the victim's
    // browser when this page loads.
    card.innerHTML = `
      <h3>${p.name}</h3>
      <p>${p.description || ''}</p>
      <div class="price">$${p.price}</div>
      <button onclick="loadReviews(${p.id}, this)">Show reviews</button>
      <div class="reviews" id="reviews-${p.id}"></div>
    `;
    container.appendChild(card);
  }
}

async function loadReviews(productId) {
  const res = await fetch(`/api/reviews/${productId}`);
  const reviews = await res.json();
  const el = document.getElementById(`reviews-${productId}`);
  // Same unsanitized-innerHTML sink for review comments -> stored XSS.
  el.innerHTML = reviews.map(r => `<div><b>${r.username}:</b> ${r.comment}</div>`).join('');
}
