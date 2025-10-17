const fs = require('fs')
const chalk = require('chalk')

//——————————[ Set Owner ]——————————//
global.ytname = "-"
global.location = "Jeeyhosting⚡"
global.ownername = "Jeeyhosting⚡"
global.ownernumber = '6283122028438' 
global.email = "desu.core@jeey.id" // gmail.com

//——————————[ Set Bot ]——————————//
global.botname = 'Asistenvirtual⁩'
global.versi = '3.0'
global.foot = '© mode Jeeyhosting'
global.idSaluran = "120363320611412761@newsletter"
global.namach = "Jeeyhosting."
global.aiUsageCount = global.aiUsageCount || {};
global.hias = "➤"
global.pairing = "jeeyvipp"

//——————————[ Set Sticker ]——————————//
global.packname = ':: Asistenvirtual ::'
global.author = `\nWaBot By Jeeyhosting⚡`
global.themeemoji = '🪀'
global.wm = "Jeeyhosting⚡"

//——————————[ Set Link ]——————————//
global.link = "https://whatsapp.com/channel/0029VagmScCGJP8IJ8roJS0P"
global.namagc = "Marketplace¹ || Jeeyhosting"
global.linkgc = "https://chat.whatsapp.com/IdXBeGq1DqRBDkdz7YbEam"
global.web = "https://www.jeeyhosting.surge.sh"
global.prefa = ['!','.','#','💐']

//——————————[ Set Payment ]——————————//
global.dana = "083834186945" // Isi no dana mu
global.gopay = "083122028438" // Isi no gopay mu
global.ovo = "083122028438" // Isi no ovo mu
global.qris = "https://files.catbox.moe/rk0ynx.jpg" // pakai fitur .tourl untuk ubah foto ke link
global.an = {
  dana: "Mohxx",
  gopay: "Mohxx",
  ovo: "Jeexx"
}

//——————————[ Set Automatic ]——————————//
// Link: https://www.ciaatopup.my.id
global.pay = {
  apikey: "CiaaTopUp_wptske92if2st5lm",
  fee: 300,
  metode: "QRISFAST",
  expired: Date.now() + (30 * 60 * 1000)
}

/* Link: https://www.ciaatopup.my.id
Gatau caranya? gini caranya 👇
- Step1 Daftar akun
Klik url web diatas lalu daftar/register untuk mendapatkan apikey kamu.

- Step2 Dapatkan apikey
Klik navbar, jika kalian menggunakan hp kik garis tiga di pojok kiri atas lalu klik "API Key" nah salin apikey nya abis tu tempel di atas.

- Step3 Verifikasi Akun
Kamu harus memverifikasi akun untuk mengaktifkan h2h(api) kamu sepenuhnya agar bisa di akses oleh bot.
Caranya tinggal kembali ke web ciaa topup lalu klik icon profil di pojok kanan atas dan klik "Support" untuk menghubungi tim support melalui WhatsApp.

Chat aja admin nya ketik gini:
"Halo mimin aku mau verifikasi akun.
Username: username kamu
Kode Referral: ZASS.ID6194
Udah itu aja, nitip salam dari zass senpai😉"

Udah tinggal tunggu pengajuan kamu diproses oleh admin nya dan duarr fitur buy otomatis nya sudah aktif plus siap pakai👌 Btw wajib sertakan kode referral ya untuk mendapatkan pelayanan yg lebih baik😏 Ohya untuk fitur .buypanel itu menggunakan apikey panel v1 di bawah ya scroll aja tar keliatan.

~ Sekian dan... au lah kokoro nangis lagi jir
*/

//——————————[ Set Pushkontak ]——————————//
global.delayjpm = 9000
global.delaypushkontak = 6000

//——————————[ Manage Vercell ]——————————//
global.vercelToken = "2A5CIYutvRA2c8lUurA9iwkK" //Your Vercel Token

//——————————[ Manage GitHub ]——————————//
global.githubToken = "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" //Your GitHub Token
global.githubUsername = "NeoS-Labs" //Your GitHub Username

//——————————[ Media Url ]——————————//
global.gif = "https://files.catbox.moe/vo1g27.mp4"
global.imgthumb = "https://files.catbox.moe/r4bb3c.jpg" 
global.imgmenu = "https://files.catbox.moe/r4bb3c.jpg" 
global.imgdoc = "https://files.catbox.moe/r4bb3c.jpg" // ukuran 1280 × 450
global.logo = "https://files.catbox.moe/0i1pef.jpeg" 
global.vn = "https://files.catbox.moe/r4bb3c.jpg" 
global.thumb_welcome = "https://files.catbox.moe/r4bb3c.jpg"

//——————————[ Api Panel V1 ]——————————//
global.egg = "15" // Isi id egg
global.nestid = "5" // Isi id nest
global.loc = "1" // Isi id location
global.domain = "https://jeeyhosting.skywin.biz.id"
global.apikey = "ptla_EPT9HEcNb7V3zMb0HcB19V0vJfffAnudPZdnI0zvB3o" // Isi api ptla
global.capikey = "ptlc_cXMOfRv11jrdnI78OW3LDRjYKhnAFaBILgXTS7YAL7Y" // Isi api ptlc

//——————————[ Api Panel V2 ]——————————//
global.egg2 = "15" // Isi id egg
global.nestid2 = "5" // Isi id nest
global.loc2 = "1" // Isi id location
global.domain2 = "https://jeeyhosting.skywin.biz.id"
global.apikey2 = "ptla_EPT9HEcNb7V3zMb0HcB19V0vJfffAnudPZdnI0zvB3o" // Isi api ptla
global.capikey2 = "ptlc_cXMOfRv11jrdnI78OW3LDRjYKhnAFaBILgXTS7YAL7Y" // Isi api ptlc

//——————————[ Api Panel PV ]——————————//
global.egg3 = "15" // Isi id egg
global.nestid3 = "5" // Isi id nest
global.loc3 = "1" // Isi id location
global.domain3 = "https://jeeyhosting.skywin.biz.id"
global.apikey3 = "ptla_EPT9HEcNb7V3zMb0HcB19V0vJfffAnudPZdnI0zvB3o" // Isi api ptla
global.capikey3 = "ptlc_cXMOfRv11jrdnI78OW3LDRjYKhnAFaBILgXTS7YAL7Y" // Isi api ptlc

//——————————[ Set Massage ]——————————//
global.loadreact = "🧿"
global.mesg = {
  slr: "Fitur ini khusus reseller! Silahkan hubungi owner untuk membeli akses",
  pv: "*[ Warm System ]* Fitur ini khusus di private chat",
  gc: "*[ Warm System ]* Fitur ini khusus grup om—____—",
  own: "*[ Warm System ]* Sok asikk fitur ini khusus manusia tertamvan",
  adm: "*[ Warm System ]* Fitur ini khusus ateminnn",
  botadm: "Jadiin admin dulu",
  load: "bentar....",
  err: "Terjadi kesalahan, coba lagi suatu saat nanti..."
}
  

let file = require.resolve(__filename)
fs.watchFile(file, () => {
    fs.unwatchFile(file)
    console.log(chalk.redBright(`Update'${__filename}'`))
    delete require.cache[file]
    require(file)
})