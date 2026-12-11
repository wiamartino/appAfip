# Form Error Handling Improvements

## Overview
Enhanced form submission error handling with better exception feedback, field-specific error messages, and improved user experience.

## Key Improvements

### 1. **Dual Toast System (Success & Error)**
- **Before:** Single success toast only
- **After:** 
  - Green toast (✓) for successful submissions
  - Red toast (✕) for errors
  - Success auto-dismisses after 3s
  - Errors auto-dismiss after 5s
  - Manual close button on both

**Example:**
```javascript
showToast('Archivo generado con éxito. Descargando...', 'success');
showToast('CUIT debe tener 11 dígitos', 'error');
```

### 2. **AJAX Form Submission**
- **Before:** Traditional form POST (page reload, limited error feedback)
- **After:**
  - Forms submit via Fetch API
  - Capture server responses without page reload
  - Handle JSON validation errors
  - Support file downloads without redirect

**Benefits:**
- Users see immediate error feedback
- No page refresh on errors
- Better UX for file downloads

### 3. **Field-Specific Error Messages**
- **Before:** Generic error toast with all messages concatenated
- **After:**
  - Server returns array of field errors
  - Each field gets its own error message
  - Red border and error text appear below field
  - Fields highlighted with `is-invalid` class

**Server Response Example:**
```json
{
  "error": {
    "message": "CUIT debe tener 11 dígitos, Organización inválida",
    "status": 400
  },
  "errors": [
    { "param": "param_snumber", "msg": "CUIT debe tener 11 dígitos" },
    { "param": "param_o", "msg": "La organización debe tener entre 2 y 64 caracteres" }
  ]
}
```

### 4. **Network Error Handling**
- **Before:** No explicit network error feedback
- **After:**
  - Catches fetch failures (network issues, timeouts)
  - Displays user-friendly error message
  - Logs error details to console for debugging

### 5. **Enhanced CSS Styling**
- **Error field state:** Red border + light red background
- **Toast styles:** Both success (green) and error (red) variants
- **Invalid feedback:** Styled error text below inputs (12px, danger color)
- **Responsive:** Toasts adapt for mobile (full width with padding)

**New CSS Classes:**
```css
.form-control.is-invalid { border: 1px solid var(--danger); }
.invalid-feedback { display: block; color: var(--danger); }
.toast.toast-error { background: var(--danger); }
.toast.toast-success { background: var(--success); }
```

## Updated Files

### `/public/scripts/app.js`
- New `showToast(message, type)` function supporting 'success' and 'error'
- New `submitFormViaAjax(form)` function for AJAX submission
- New `displayFieldErrors(form, errorDetails)` function for per-field errors
- New `clearFieldErrors(form)` function to reset error states
- Submit handler now uses AJAX instead of form post

### `/public/stylesheets/style.css`
- Added `.is-invalid` class styling
- Added `.invalid-feedback` display rules
- Added `.toast-error` variant
- Improved error field visual feedback

### `/middlewares/errorHandler.js`
- Enhanced error response to include `validationErrors` array
- Better handling of validation error details in JSON responses

### `/routes/index.js`
- Both `/getCerts` and `/getP12` routes now populate `err.validationErrors`
- Validation errors include param (the field name) and msg for field-specific feedback; submitted values are not echoed back

### `/views/index.ejs`
- Updated toast div with initial class `toast-success`
- Better aria-live setup for accessibility

## Usage Flow

### Successful Submission
1. User fills form and clicks submit
2. Client-side validation passes
3. Form submits via AJAX
4. Server processes and returns file
5. Green success toast appears
6. File downloads automatically
7. Toast auto-dismisses after 3s

### Validation Error
1. User fills form with invalid data
2. Server receives request
3. Validation fails (e.g., CUIT format)
4. Server returns 400 + JSON with field errors
5. Red error toast appears with summary message
6. Invalid fields highlighted with red border
7. Field-specific error messages appear below inputs
8. Toast auto-dismisses after 5s

### Network Error
1. Network request fails (offline, server down)
2. Fetch catches exception
3. Red error toast: "Error de red: ..."
4. Console logs full error details
5. User can retry

## Backward Compatibility
- HTML forms still have `action` and `method` attributes (fallback for JS-disabled browsers)
- Server error responses include both HTML and JSON formats
- All existing validation logic unchanged

## Testing
All 8 tests continue to pass with new error handling:
```
Test Suites: 3 passed, 3 total
Tests:       8 passed, 8 total
```

Tests validate:
- GET / returns 200
- POST /getCerts with valid data accepted
- POST /getCerts with invalid data returns 400 + JSON
- POST /getP12 with valid files accepted
- POST /getP12 without files returns 400 + JSON
