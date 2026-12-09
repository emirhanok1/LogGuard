# Başlangıç kaynakçası ve doğrulama notları

Erişim tarihi: **2 Aralık 2026**. Kaynaklar Faz 1'de başlatıldı; rapor boyunca güncellenecek. Aşağıdaki özetler kaynakların kapsamını belirtir; LogGuard tasarımının kaynak tarafından onaylandığını ifade etmez.

| Anahtar | Birincil kaynak | Kullanım / durum |
| --- | --- | --- |
| S1 | MITRE. (t.y.). *Indicator Removal, T1070*. https://attack.mitre.org/techniques/T1070/ | Güncel taktik Stealth; teknik nesnesi v3.0, son değişiklik 12.05.2026. Log girdilerinin silinmesi/değiştirilmesi. Üst teknik eşleştirmesi bizim gerekçeli yorumumuz. |
| S2 | MITRE. (t.y.). *CWE-862: Missing Authorization*. https://cwe.mitre.org/data/definitions/862.html | İşlem yetkilendirme kontrolünün bulunmaması. |
| S3 | OWASP Foundation. (t.y.). *Authorization Cheat Sheet*. https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html | Varsayılan ret ve her istekte yetki kontrolü. |
| S4 | OWASP Foundation. (t.y.). *Logging Cheat Sheet*. https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html | Loglara erişim sınırı, müdahale tespiti, aktarım ve saklama koruması. |
| S5 | Kent, K., & Souppaya, M. (2006). *Guide to Computer Security Log Management* (NIST SP 800-92). NIST. https://doi.org/10.6028/NIST.SP.800-92 | Nihai yayın. Genel log yönetim rehberi; doğrudan HMAC zinciri tarifi olarak kullanılmaz. |
| S6 | Scarfone, K., & Souppaya, M. (2023). *Cybersecurity Log Management Planning Guide* (NIST SP 800-92 Rev. 1, Initial Public Draft). NIST. https://csrc.nist.gov/pubs/sp/800/92/r1/ipd | 11.10.2023 tarihli **taslak**; nihai standart diye sunulmaz. |
| S7 | Pallets. (t.y.). *Flask Documentation: Installation; Testing Flask Applications*. https://flask.palletsprojects.com/en/stable/installation/ ; https://flask.palletsprojects.com/en/stable/testing/ | Sanal ortam ve Flask test istemcisi. |
| S8 | Krawczyk, H., Bellare, M., & Canetti, R. (1997). *HMAC: Keyed-Hashing for Message Authentication* (RFC 2104). https://www.rfc-editor.org/rfc/rfc2104.html ; Python Software Foundation. (t.y.). *hmac*. https://docs.python.org/3/library/hmac.html | HMAC temeli ve güvenli etiket karşılaştırması. Zincir/checkpoint LogGuard tasarımıdır. |
| S9 | Pallets. (t.y.). *Blueprints and Views; Security Considerations*. https://flask.palletsprojects.com/en/stable/tutorial/views/ ; https://flask.palletsprojects.com/en/stable/web-security/ | Faz 2 uygulama yapısı, oturum/CSRF ve istek sınırları. |
| S10 | Pallets. (t.y.). *Werkzeug Utilities: Security Helpers*. https://werkzeug.palletsprojects.com/en/stable/utils/#werkzeug.security.generate_password_hash | Sentetik hesapların parola hash'leri ve doğrulaması. |
| S11 | MITRE. (t.y.). *CWE-778: Insufficient Logging*. https://cwe.mitre.org/data/definitions/778.html | Güvenlik açısından kritik olayın (burada audit silme) loglanmaması; zafiyetli sürümde iz bırakmayan silme. Erişim: 9 Aralık 2026. |

## Kullanılmayan eşleştirmeler

- CWE-117: bu çekirdekte log injection uygulanmadığı için ana zafiyet değildir.
- T1070.003: komut geçmişi silme demosu yoktur.
- T1070.004: SQL audit satırı silme kendiliğinden dosya silme değildir; alt teknik zorlanmaz.
- CVE: kendi eğitim örneğimiz için gerçek ürün CVE'si uydurulmaz.

## Bibliyografik not

Bu dosya APA temelli başlangıç kaydıdır. Nihai raporda her kaynağa metin içinde atıf verilecek, kurumsal yazarlar ve sayfa başlıkları tek biçime getirilecek. S8 iki kaynağı içerir; nihai kaynakçada ayrı girdilere bölünecek. Ders PDF'sinin bibliyografik bilgileri ekipçe doğrulanacak; öğretim materyali depoda paylaşılmadı.
