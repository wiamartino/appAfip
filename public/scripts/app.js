// Minimal client-side validation & UX enhancements without external libraries
(function() {
  function attachValidation(formId) {
    var form = document.getElementById(formId);
    if (!form) return;
    form.addEventListener('submit', function(e) {
      if (!form.checkValidity()) {
        e.preventDefault();
        e.stopPropagation();
        form.classList.add('was-validated');
      } else {
        // Valid form: show success toast and clear validation state
        showToast();
      }
    });
  }

  function showToast() {
    var toast = document.getElementById('successToast');
    if (!toast) return;
    
    toast.classList.add('show');
    
    // Auto-dismiss after 3 seconds
    var timer = setTimeout(function() {
      hideToast();
    }, 3000);
    
    // Manual dismiss button
    var closeBtn = toast.querySelector('.toast-close');
    if (closeBtn) {
      closeBtn.addEventListener('click', function() {
        clearTimeout(timer);
        hideToast();
      });
    }
  }

  function hideToast() {
    var toast = document.getElementById('successToast');
    if (toast) {
      toast.classList.remove('show');
    }
  }

  attachValidation('getcertsForm');
  attachValidation('getP12Form');
})();
