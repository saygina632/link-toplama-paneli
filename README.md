# link-toplama-paneli
## Giriş

`PANEL_PASSWORD` (giriş parolası) ve `SESSION_SECRET` (oturum imza anahtarı, en az 32 karakter rastgele değer) ortam değişkenleri zorunludur; biri eksikse uygulama başlamaz. /health dışındaki tüm yollar giriş gerektirir.

`TRUST_PROXY` (isteğe bağlı): Railway üzerinde otomatik açılır ve hız sınırı için istemci IP'si `X-Real-IP` başlığından alınır; `X-Forwarded-For` hiç kullanılmaz. Railway dışında başlıklar yok sayılır.
