(() => {
  const params = new URLSearchParams(window.location.search);
  const reasonMap = {
    blocked_domain: "نطاق أو موقع محظور",
    blocked_keyword_url: "رابط يحتوي على كلمة مفتاحية محظورة",
    blocked_keyword_title: "عنوان الصفحة يحتوي على كلمة مفتاحية محظورة",
    blocked_keyword_content: "محتوى الصفحة يحتوي على كلمة مفتاحية محظورة",
    blocked_keyword_input: "إدخال كلمة مفتاحية محظورة",
    youtube_safe_search: "البحث الآمن في يوتيوب (كلمة محظورة)",
    blocked_shorts: "تم حظر YouTube Shorts",
    blocked_reels: "تم حظر Instagram Reels",
    blocked_tiktok: "تم حظر TikTok"
  };

  const reason = params.get("reason") || "";
  const detail = params.get("detail") || "";
  const quote = params.get("quote") || "";

  document.getElementById("reasonText").textContent = reasonMap[reason] || reason || "مخالفة سياسة الحظر";
  document.getElementById("detailText").textContent = detail || "محتوى غير مسموح به";
  if (quote) {
    const p = document.querySelector("main.card p");
    if (p) p.textContent = quote;
  }

  document.getElementById("backBtn").addEventListener("click", () => {
    window.location.replace("about:blank");
  });
})();
