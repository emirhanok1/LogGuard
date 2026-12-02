# LogGuard çalışma kuralları

- Önce README ve docs/05-fazlar-ve-is-devri.md dosyasını oku.
- Kullanıcı farklı istemedikçe yalnızca etkin fazı geliştir; Faz 1'de saldırı işlevini veya collector'ı tamamlanmış gösterme.
- Belgeleri Türkçe, Python sembollerini İngilizce yaz.
- T1070 saldırgan davranışıdır; CWE-862 tasarlanan eksik yetkilendirme zafiyetidir. İkisini eşitleme.
- Sadece projeye ait sentetik verilerle, yerel laboratuvarda çalış. Gerçek loglara veya dış hedeflere müdahale etme.
- HMAC zincirini üreten collector'dır; web uygulamasına zincir anahtarını verme.
- JSON Lines biçimini veya dosyanın append modunu işletim sistemi seviyesinde değiştirilemezlik diye sunma.
- Kaynak yorumlarını ve deney beklentilerini ölçülmüş sonuçlardan ayrı tut. Kaynak, CVE veya başarı oranı uydurma.
- Değişiklikten sonra ilgili pytest testlerini çalıştır; devir belgesinde komutu, sonucu ve kalan işi yaz.
- Sırlar, .env, çalışma veritabanları, anahtarlar ve kişisel verileri commit etme.
- Kullanıcı istemedikçe yeni altyapı, ML, bulut servisi veya başka ajan ekleme.
