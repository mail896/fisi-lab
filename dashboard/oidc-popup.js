// Report only completion. The opener verifies origin, window and account itself.
if (window.opener && !window.opener.closed) {
  window.opener.postMessage({type: 'cisco-lab-login-complete'}, window.location.origin);
  window.close();
}
