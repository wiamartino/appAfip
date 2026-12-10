// Minimal client-side validation & UX enhancements without external libraries
(function() {
  var toastTimer = null;

  function getToast() {
    return document.getElementById('successToast');
  }

  function hideToast() {
    var toast = getToast();
    if (toast) {
      toast.classList.remove('show');
    }
  }

  // Generic toast display (success or error)
  function showToast(message, type) {
    var toast = getToast();
    if (!toast) { return; }

    var messageSpan = toast.querySelector('.toast-message');
    var icon = toast.querySelector('.toast-icon');
    var isError = type === 'error';

    if (messageSpan) {
      messageSpan.textContent = message;
    }
    if (icon) {
      icon.textContent = isError ? '✕' : '✓';
    }
    toast.classList.toggle('toast-error', isError);
    toast.classList.toggle('toast-success', !isError);
    toast.classList.add('show');

    // Auto-dismiss (un solo temporizador activo a la vez)
    clearTimeout(toastTimer);
    toastTimer = setTimeout(hideToast, isError ? 5000 : 3000);
  }

  function initToast() {
    hideToast();
    var toast = getToast();
    var closeBtn = toast && toast.querySelector('.toast-close');
    if (closeBtn) {
      closeBtn.addEventListener('click', function() {
        clearTimeout(toastTimer);
        hideToast();
      });
    }
  }

  // Guarda el texto original de cada mensaje de error para poder restaurarlo
  function rememberFeedbackText(form) {
    form.querySelectorAll('.invalid-feedback').forEach(function(feedback) {
      feedback.dataset.defaultText = feedback.textContent;
    });
  }

  function clearFieldErrors(form) {
    form.querySelectorAll('.is-invalid').forEach(function(field) {
      field.classList.remove('is-invalid');
    });
    form.querySelectorAll('.invalid-feedback').forEach(function(feedback) {
      feedback.style.display = '';
      if (feedback.dataset.defaultText !== undefined) {
        feedback.textContent = feedback.dataset.defaultText;
      }
    });
    form.classList.remove('was-validated');
  }

  // errorDetails: { nombreDelCampo: 'mensaje' }
  function displayFieldErrors(form, errorDetails) {
    Object.keys(errorDetails).forEach(function(fieldName) {
      var field = form.elements[fieldName];
      if (!field || !field.classList) { return; }
      field.classList.add('is-invalid');
      var feedback = field.parentElement.querySelector('.invalid-feedback');
      if (feedback) {
        feedback.textContent = errorDetails[fieldName];
        feedback.style.display = 'block';
      }
    });
  }

  // Obtiene el nombre de archivo del encabezado Content-Disposition
  function filenameFromResponse(response, fallback) {
    var header = response.headers.get('content-disposition');
    if (!header) { return fallback; }

    var encoded = /filename\*\s*=\s*(?:UTF-8|utf-8)''([^;]+)/.exec(header);
    if (encoded) {
      try {
        return decodeURIComponent(encoded[1].trim());
      } catch (_e) {
        // continuar con filename=
      }
    }
    var plain = /filename\s*=\s*"?([^";]+)"?/.exec(header);
    return plain ? plain[1].trim() : fallback;
  }

  function downloadBlob(blob, filename) {
    var url = window.URL.createObjectURL(blob);
    var link = document.createElement('a');
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    // Liberar la URL después de que el navegador inicie la descarga
    setTimeout(function() {
      window.URL.revokeObjectURL(url);
    }, 1000);
  }

  function setBusy(form, busy) {
    var submit = form.querySelector('[type="submit"]');
    if (!submit) { return; }
    if (busy) {
      submit.dataset.label = submit.value;
      submit.value = 'Generando...';
    } else if (submit.dataset.label) {
      submit.value = submit.dataset.label;
    }
    submit.disabled = busy;
  }

  function submitFormViaAjax(form) {
    var formData = new FormData(form);
    var actionUrl = form.getAttribute('action');
    var method = form.getAttribute('method') || 'POST';

    setBusy(form, true);

    fetch(actionUrl, {
      method: method,
      body: formData,
      // Pedir errores en JSON (los éxitos son archivos binarios)
      headers: { Accept: 'application/json' }
    })
      .then(function(response) {
        var contentType = response.headers.get('content-type') || '';
        if (!response.ok) {
          if (contentType.indexOf('application/json') !== -1) {
            return response.json().then(function(data) {
              return { ok: false, data: data };
            });
          }
          return response.text().then(function(text) {
            return { ok: false, text: text, status: response.status };
          });
        }
        return response.blob().then(function(blob) {
          return { ok: true, blob: blob, filename: filenameFromResponse(response, 'archivo_generado') };
        });
      })
      .then(function(result) {
        if (result.ok) {
          downloadBlob(result.blob, result.filename);
          showToast('Archivo generado con éxito. Descargando...', 'success');
          form.reset();
          clearFieldErrors(form);
          return;
        }

        if (result.data && result.data.error) {
          var message = result.data.error.message || String(result.data.error);
          showToast(message, 'error');

          if (Array.isArray(result.data.errors)) {
            var fieldErrors = {};
            result.data.errors.forEach(function(err) {
              var name = err.param || err.path;
              if (name && !fieldErrors[name]) {
                fieldErrors[name] = err.msg;
              }
            });
            displayFieldErrors(form, fieldErrors);
          }
        } else if (result.status === 429) {
          showToast('Demasiadas solicitudes. Intente nuevamente en unos minutos.', 'error');
        } else if (result.text) {
          showToast('Error al procesar la solicitud: ' + result.text, 'error');
        } else {
          showToast('Error desconocido. Intente nuevamente.', 'error');
        }
      })
      .catch(function(error) {
        showToast('Error de red: ' + error.message, 'error');
        console.error('Form submission error:', error);
      })
      .then(function() {
        setBusy(form, false);
      });
  }

  function attachValidation(formId) {
    var form = document.getElementById(formId);
    if (!form) { return; }

    rememberFeedbackText(form);

    form.addEventListener('submit', function(e) {
      e.preventDefault();
      e.stopPropagation();

      clearFieldErrors(form);

      if (!form.checkValidity()) {
        form.classList.add('was-validated');
        showToast('Por favor, revise los campos marcados.', 'error');
        return;
      }

      submitFormViaAjax(form);
    });
  }

  initToast();
  attachValidation('getcertsForm');
  attachValidation('getP12Form');
})();
