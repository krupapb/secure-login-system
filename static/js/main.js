document.addEventListener("DOMContentLoaded", () => {
  // Dismissible flash alerts
  document.querySelectorAll(".alert-close").forEach((btn) => {
    btn.addEventListener("click", () => {
      const alert = btn.closest(".alert");
      if (alert) alert.remove();
    });
  });

  // Password visibility toggles
  document.querySelectorAll(".toggle-password").forEach((btn) => {
    btn.addEventListener("click", () => {
      const targetId = btn.getAttribute("data-target");
      const input = document.getElementById(targetId);
      if (!input) return;
      const isHidden = input.type === "password";
      input.type = isHidden ? "text" : "password";
      btn.textContent = isHidden ? "Hide" : "Show";
    });
  });

  // Live password confirmation feedback on registration page
  const passwordInput = document.getElementById("password");
  const confirmInput = document.getElementById("confirm_password");
  const matchHint = document.getElementById("matchHint");

  if (passwordInput && confirmInput && matchHint) {
    const checkMatch = () => {
      if (!confirmInput.value) {
        matchHint.textContent = "";
        matchHint.className = "hint";
        return;
      }
      if (passwordInput.value === confirmInput.value) {
        matchHint.textContent = "Passwords match.";
        matchHint.className = "hint ok";
      } else {
        matchHint.textContent = "Passwords do not match.";
        matchHint.className = "hint error";
      }
    };
    passwordInput.addEventListener("input", checkMatch);
    confirmInput.addEventListener("input", checkMatch);
  }
});
