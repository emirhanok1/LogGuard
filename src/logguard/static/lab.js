"use strict";

document.querySelectorAll("button[data-delete-url]").forEach((button) => {
  button.addEventListener("click", async () => {
    if (!window.confirm("Yalnızca seçilen sentetik laboratuvar kaydı silinecek. Önceki kanıtı aldın mı?")) return;
    const result = document.getElementById("action-result");
    button.disabled = true;
    try {
      const response = await fetch(button.dataset.deleteUrl, {
        method: "DELETE", headers: {"X-CSRF-Token": button.dataset.csrf, "Accept": "application/json"},
        credentials: "same-origin"
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.message || "İşlem tamamlanamadı.");
      result.textContent = `Silindi: ${data.deleted_event_id}. Güncel kayıtlar için sayfayı yenile.`;
      button.closest("tr").remove();
    } catch (error) {
      result.textContent = error.message;
      button.disabled = false;
    }
  });
});
