// Minimal client-side validation & UX enhancements without external libraries
(function() {
  // Initialize toast (ensure it starts hidden)
  function initToast() {
    var toast = document.getElementById('successToast');
    if (toast) {
      toast.classList.remove('show');
    }
  }

  // Generic toast display (success or error)
  function showToast(message, type) {
    var toast = document.getElementById('successToast');
    if (!toast) return;
    
    var messageSpan = toast.querySelector('.toast-message');
    var icon = toast.querySelector('.toast-icon');
    
    // Update message and styling based on type
    if (messageSpan) {
      messageSpan.textContent = message;
    }
    
    if (icon) {
      if (type === 'error') {
        icon.textContent = '✕';
        toast.classList.add('toast-error');
        toast.classList.remove('toast-success');
      } else {
        icon.textContent = '✓';
        toast.classList.add('toast-success');
        toast.classList.remove('toast-error');
      }
    }
    
    toast.classList.add('show');
    
    // Auto-dismiss after 3 seconds
    var timer = setTimeout(function() {
      hideToast();
    }, type === 'error' ? 5000 : 3000);
    
    // Manual dismiss button
    var closeBtn = toast.querySelector('.toast-close');
    if (closeBtn) {
      closeBtn.onclick = function() {
        clearTimeout(timer);
        hideToast();
      };
    }
  }

  function hideToast() {
    var toast = document.getElementById('successToast');
    if (toast) {
      toast.classList.remove('show');
    }
  }

  function clearFieldErrors(form) {
    var feedbacks = form.querySelectorAll('.invalid-feedback');
    feedbacks.forEach(function(feedback) {
      feedback.style.display = '';
    });
    form.classList.remove('was-validated');
  }

  function displayFieldErrors(form, errorDetails) {
    // If errorDetails is an object with field-specific errors
    if (typeof errorDetails === 'object' && !Array.isArray(errorDetails)) {
      Object.keys(errorDetails).forEach(function(fieldName) {
        var field = form.elements[fieldName];
        if (field) {
          field.classList.add('is-invalid');
          // Find the feedback div for this field (should be next sibling or nearby)
          var feedback = field.parentElement.querySelector('.invalid-feedback');
          if (feedback) {
            feedback.textContent = errorDetails[fieldName];
            feedback.style.display = 'block';
          }
        }
      });
    }
  }

  function attachValidation(formId) {
    var form = document.getElementById(formId);
    if (!form) return;

    form.addEventListener('submit', function(e) {
      e.preventDefault();
      e.stopPropagation();

      // Clear previous field errors
      clearFieldErrors(form);

      if (!form.checkValidity()) {
        // Client-side validation failed
        form.classList.add('was-validated');
        showToast('Por favor, revise los campos marcados.', 'error');
        return;
      }

      // Valid form: submit via AJAX to capture server errors
      submitFormViaAjax(form);
    });
  }

  function submitFormViaAjax(form) {
    var formData = new FormData(form);
    var actionUrl = form.getAttribute('action');
    var method = form.getAttribute('method') || 'POST';

    fetch(actionUrl, {
      method: method,
      body: formData
    })
    .then(function(response) {
      // Check if response is JSON
      var contentType = response.headers.get('content-type');
      if (contentType && contentType.includes('application/json')) {
        return response.json().then(function(data) {
          return { ok: response.ok, data: data };
        });
      } else {
        // Non-JSON response (file download or HTML error)
        if (response.ok) {
          return response.blob().then(function(blob) {
            return { ok: response.ok, blob: blob };
          });
        } else {
          return response.text().then(function(text) {
            return { ok: false, error: text };
          });
        }
      }
    })
    .then(function(result) {
      if (result.ok) {
        // Success: file download or data
        if (result.blob) {
          // Trigger file download
          var url = window.URL.createObjectURL(result.blob);
          var link = document.createElement('a');
          link.href = url;
          link.download = 'archivo_generado';
          document.body.appendChild(link);
          link.click();
          document.body.removeChild(link);
          window.URL.revokeObjectURL(url);
        }
        showToast('Archivo generado con éxito. Descargando...', 'success');
        form.reset();
        form.classList.remove('was-validated');
      } else {
        // Server error (validation or other)
        if (result.data && result.data.error) {
          var message = result.data.error.message || result.data.error;
          showToast(message, 'error');
          
          // Try to parse field-specific errors
          if (result.data.errors && Array.isArray(result.data.errors)) {
            var fieldErrors = {};
            result.data.errors.forEach(function(err) {
              fieldErrors[err.param] = err.msg;
            });
            displayFieldErrors(form, fieldErrors);
            form.classList.add('was-validated');
          }
        } else if (result.error) {
          showToast('Error al procesar la solicitud: ' + result.error, 'error');
        } else {
          showToast('Error desconocido. Intente nuevamente.', 'error');
        }
      }
    })
    .catch(function(error) {
      // Network error
      showToast('Error de red: ' + error.message, 'error');
      console.error('Form submission error:', error);
    });
  }

  // Initialize on page load
  initToast();
  attachValidation('getcertsForm');
  attachValidation('getP12Form');
})();
