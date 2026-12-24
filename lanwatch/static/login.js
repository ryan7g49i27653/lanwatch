'use strict';
const $ = s => document.querySelector(s);
$('#login').addEventListener('submit', async e => {
  e.preventDefault();
  const button = $('#login button');
  button.disabled = true;
  $('#error').textContent = '';
  try {
    const r = await fetch('/api/login', {method: 'POST', headers: {'Content-Type': 'application/json', 'X-Lanwatch': '1'},
      body: JSON.stringify({username: $('#username').value, password: $('#password').value})});
    if (r.ok) { location.replace('/'); return; }
    $('#error').textContent = r.status === 401 ? 'Wrong username or password.' :
      r.status === 429 ? 'Too many attempts. Wait a moment and try again.' : `Sign-in failed (error ${r.status}).`;
    if (r.status === 401) { $('#password').value = ''; $('#password').focus(); }
  } catch { $('#error').textContent = 'Could not reach the server.'; }
  button.disabled = false;
});
