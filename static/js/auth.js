/* SecureWatch — Login & Registration micro-interactions */

document.addEventListener("DOMContentLoaded", () => {
  // Password show/hide toggles
  document.querySelectorAll("[data-toggle-pw]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = document.getElementById(btn.dataset.togglePw);
      if (!target) return;
      const showing = target.type === "text";
      target.type = showing ? "password" : "text";
      btn.textContent = showing ? "Show" : "Hide";
    });
  });

  // Demo credential quick-fill buttons on Login page
  document.querySelectorAll("[data-fill-user]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const userInput = document.getElementById("username");
      const pwInput = document.getElementById("password");
      if (userInput && pwInput) {
        userInput.value = btn.dataset.fillUser;
        pwInput.value = btn.dataset.fillPw;
        pwInput.focus();
      }
    });
  });

  // Live password strength indicator on Register page
  const pwField = document.getElementById("password");
  const meter = document.getElementById("strength-meter");
  const hint = document.getElementById("strength-hint");

  if (pwField && meter && hint) {
    const segs = Array.from(meter.querySelectorAll(".strength-seg"));
    const colors = ["#ef4444", "#f59e0b", "#38bdf8", "#00e5a0"];
    const labels = [
      "Weak — add length, mixed case, numbers & symbols.",
      "Fair — include another character class.",
      "Good — almost enterprise-grade.",
      "Strong — meets SecureWatch policy."
    ];

    pwField.addEventListener("input", () => {
      const v = pwField.value;
      let score = 0;
      if (v.length >= 8) score++;
      if (/[A-Z]/.test(v) && /[a-z]/.test(v)) score++;
      if (/\d/.test(v)) score++;
      if (/[^A-Za-z0-9]/.test(v)) score++;

      segs.forEach((seg, idx) => {
        seg.style.background = idx < score ? colors[Math.max(0, score - 1)] : "rgba(148,163,184,0.18)";
      });
      hint.textContent = v.length === 0 ? "Use uppercase, lowercase, a number, and a symbol." : labels[Math.max(0, score - 1)];
      hint.style.color = score === 4 ? "#00e5a0" : "var(--text-muted)";
    });
  }
});
