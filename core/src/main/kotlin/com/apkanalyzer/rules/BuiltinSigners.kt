package com.apkanalyzer.rules

/**
 * Встроенный каталог официальных подписей популярных приложений.
 *
 * Источник SHA-256 сертификатов: внутренняя база AppVerifier (github.com/soupslurpr/AppVerifier,
 * ISC License, © 2024–2025 soupslurpr) — каждая запись проверена по официальному источнику приложения
 * (сайт, GitHub, Google Play). Пять записей дополнительно сверены с настоящими APK из замера качества
 * (Aegis, Bitwarden, Obtainium, Orbot, Organic Maps). Разработчики и названия добавлены вручную.
 *
 * Сгенерировано скриптом; обновляется вместе с приложением после проверки новых сертификатов.
 */
internal object BuiltinSigners {
    private fun s(pkg: String, developer: String, labels: Set<String>, vararg sha256: String): TrustedSigner {
        require(pkg.isNotBlank() && '.' in pkg) { "Некорректный пакет в каталоге: $pkg" }
        require(sha256.isNotEmpty() && sha256.all(TrustedSigners::isFingerprint)) { "Некорректный сертификат: $pkg" }
        require(sha256.distinct().size == sha256.size) { "Дубликат сертификата: $pkg" }
        return TrustedSigner(pkg, developer, sha256.toSet(), labels)
    }

    val ALL: Map<String, TrustedSigner> = listOf(
        // Published in https://github.com/soupslurpr/AppVerifier README; APK verified independently.
        s("dev.soupslurpr.appverifier", "AppVerifier", emptySet(), "3a04a80b2a88334c747485f0b2151640a38bb3d2d73a8eab81df503e0f0202b2"),
        s("app.accrescent.client", "Accrescent", emptySet(), "067a40c4193aad51ac87f9ddfdebb15e24a1850babfa4821c28c5c25c3fdc071"),
        s("app.grapheneos.apps", "GrapheneOS", emptySet(), "3384c31fce4a7c008a8f7b2652bc48cc4321f1d2c877b18e30a4ed619af12f6b"),
        s("app.organicmaps", "Organic Maps", emptySet(), "9d5a95658fec4ea2fdc1e0a696e369e5b938d2e30a28edff50ae99bda27e8fa3", "b9c7ae79a5a90270df08a132e536b9c666f5bef1f59b304fcecf8687865e4b5b", "e216fc386c327ec88d056026f1dea27be2bc3f9d7ee956e4361c4b64ec459fe9"),
        s("app.organicmaps.web", "Organic Maps", emptySet(), "b9c7ae79a5a90270df08a132e536b9c666f5bef1f59b304fcecf8687865e4b5b"),
        s("ch.protonmail.android", "Proton AG", setOf("Proton Mail"), "dcc9439ec1a6c6a8d0203f3423ee42bcc8b970628e53cb73a0393f398dd5b853"),
        s("ch.protonvpn.android", "Proton AG", setOf("Proton VPN"), "950ee2d4d0a43ffba7ee1da9541c4a13defe81eb697ba7d24c17f6f886e32124", "dcc9439ec1a6c6a8d0203f3423ee42bcc8b970628e53cb73a0393f398dd5b853"),
        s("chat.simplex.app", "SimpleX Chat", emptySet(), "3c52c4fd3cad1c07c9b00a7080e358fab9fefcb8af5aec147765f16d0f21ad85", "5e3edcc200fba8d5f488f3ca4c325b0578c56a9c03a1ccb5929cd75c7e57e24d", "aec195dcfd4614bd3a91ec26d1d514c87571c5cc8dcf48083f9283143ca2b9a6"),
        s("cloud.pablos.overload", "", emptySet(), "bd39cab0cb224d4ae0979511f3241ed8858d1af86937b7c6397be4ba7ec1a2b4"),
        s("com.amazon.mShop.android.shopping", "Amazon", emptySet(), "2f19adeb284eb36f7f07786152b9a1d14b21653203ad0b04ebbf9c73ab6d7625"),
        s("com.amazon.venezia", "", emptySet(), "2f19adeb284eb36f7f07786152b9a1d14b21653203ad0b04ebbf9c73ab6d7625"),
        s("com.android.vending", "Google LLC", setOf("Google Play Store", "Google Play Маркет", "Play Маркет"), "7ce83c1b71f3d572fed04c8d40c5cb10ff75e6d87d9df6fbd53f0468c2905053", "f0fd6c5b410f25cb25c3b53346c8972fae30f8ee7411df910480ad6b2d60db83"),
        s("com.apps.adrcotfas.goodtime", "", emptySet(), "5f72280144595176b664f48d0f80e48b6f300bf760988ce66079b18844f24e90", "f956d7c5fd4990aa43d4f2ff254c70f63d6e3823684d35a7503280a59748b07c"),
        s("com.aurora.store", "Aurora OSS", emptySet(), "4c626157ad02bda3401a7263555f68a79663fc3e13a4d4369a12570941aa280f", "5c83c7672b929955dc0a1db89a5e6ae4389e2eae7ec939956041694e5815f532"),
        s("com.aurora.store.nightly", "Aurora OSS", emptySet(), "4c626157ad02bda3401a7263555f68a79663fc3e13a4d4369a12570941aa280f"),
        s("com.beemdevelopment.aegis", "Beem Development", emptySet(), "09cfde62e2a81c8050d3be4c20e3f8d8ddd01531be1b47cb3b0eec213f641f89", "c6db80a8e14e5230c1de8415ef820d13dc901d8fe33cf3acb57b6862d858a823"),
        s("com.brave.browser", "Brave Software", setOf("Brave"), "9c2db70513515fdbfbbc585b3edf3d7123d4dc67c94ffd306361c1d79bbf18ac"),
        s("com.collabora.libreoffice", "Collabora", emptySet(), "573258c84e149b5f4d9299e7434b2b69a8410372921d4ae586ba91ec767892cc"),
        s("com.dominospizza", "Domino's Pizza", emptySet(), "9759e15bc7ad25fba05d433616e51ce504092ef04f63c361365cfdfedadd3bfc"),
        s("com.duolingo", "Duolingo", setOf("Duolingo"), "1233ff6de4c70ef4d7deae54af15b167fc7cfd2539517bd2175870f3cb771731"),
        s("com.einnovation.temu", "Temu", setOf("Temu"), "8adefece3749dcf23c3ceb3a8bbbc9a1d88091b676300588911bb58b85970baf"),
        s("com.flauschcode.broccoli", "", emptySet(), "738e4f5a7ca828e800c022ab44ab51728e66001e61d350e27ce7d9dfcf0f6b99", "bfa3f7da109f7d3307106ec4862815df82e8a4ebca740d3845ed579750112af6"),
        s("com.fmsys.snapdrop", "", emptySet(), "0c97df802ba6f993cb0edac2ec86b66340e6584eae7f98391098dd3b1dd5727e", "d66acae24b359b806de83091b6b5b4e855badd018f5f1b33c1b5f11771d6d31e"),
        s("com.fsck.k9", "K-9 Mail / Thunderbird", emptySet(), "55c8a523b97335f5bf60dfe8a9f3e1dde744516d9357e80a925b7b22e4f55524", "c430665e3662253b2078dcda350c2c6ce44d915a3d8a147b63ced619bb9e8576"),
        s("com.github.lamarios.clipious", "", emptySet(), "19de04e5d68466069d30ec63c6ba7d9e3cf73b5d61cb4b3762c2b9b253ecbd03"),
        s("com.github.libretube", "LibreTube", emptySet(), "720c4fcecf738a41d033b9fbe0bef97ac232030ce93e274d2e0ae232e44eeace", "a86631e8cc555838e8dfc29019fb0f7dac333ef1cda1139c424d1a08d68a030b"),
        s("com.github.muellerma.coffee", "", emptySet(), "70b160c0f6574ebe9ffeb0f3ae9348714152224abe7ddc481ccb843e84f69912", "90431b465b440331145c769c40d872b079be1540508822cdfc3a2ac397d46cae"),
        s("com.github.olga_yakovleva.rhvoice.android", "", emptySet(), "10790273b7c568b3c311354d473d4b83b4820712e1f595e324c4ddb9672bd23a", "ed6bf5a8da10f1dfb10384f39bd5859c06617c9bf35e24b386902e5092cb09ea"),
        s("com.google.android.GoogleCamera", "Google LLC", setOf("Pixel Camera", "Камера Pixel"), "f0fd6c5b410f25cb25c3b53346c8972fae30f8ee7411df910480ad6b2d60db83"),
        s("com.google.android.apps.maps", "Google LLC", setOf("Maps", "Карты", "Google Maps"), "7ce83c1b71f3d572fed04c8d40c5cb10ff75e6d87d9df6fbd53f0468c2905053", "f0fd6c5b410f25cb25c3b53346c8972fae30f8ee7411df910480ad6b2d60db83"),
        s("com.google.android.gms", "Google LLC", setOf("Google Play services", "Сервисы Google Play"), "5f2391277b1dbd489000467e4c2fa6af802430080457dce2f618992e9dfb5402", "7ce83c1b71f3d572fed04c8d40c5cb10ff75e6d87d9df6fbd53f0468c2905053", "f0fd6c5b410f25cb25c3b53346c8972fae30f8ee7411df910480ad6b2d60db83"),
        s("com.google.android.gsf", "Google LLC", emptySet(), "5f2391277b1dbd489000467e4c2fa6af802430080457dce2f618992e9dfb5402", "7ce83c1b71f3d572fed04c8d40c5cb10ff75e6d87d9df6fbd53f0468c2905053", "f0fd6c5b410f25cb25c3b53346c8972fae30f8ee7411df910480ad6b2d60db83"),
        s("com.google.android.inputmethod.latin", "Google LLC", setOf("Gboard"), "7ce83c1b71f3d572fed04c8d40c5cb10ff75e6d87d9df6fbd53f0468c2905053", "f0fd6c5b410f25cb25c3b53346c8972fae30f8ee7411df910480ad6b2d60db83"),
        s("com.google.android.markup", "Google LLC", emptySet(), "ba835740b0898dbb0ffdcb00f53f9c90d3194b64c39a5588478f9a1aad79144f"),
        // https://www.youtube.com/.well-known/assetlinks.json — проверено 27.11.2026.
        s("com.google.android.youtube", "Google LLC", setOf("YouTube"), "3d7a1223019aa39d9ea0e3436ab7c0896bfb4fb679f4de5fe7c23f326c8f994a", "5aad2bee6db95d17e05a08d7d1e64c10a1511879154483916b6ae6c7fd9cb0c6", "7fd2cea30c3a6022eb29419ce8f6f92ce8a4bd35b0cc879ed3cca6cbf5e9992d"),
        s("com.kunzisoft.keepass.free", "Kunzisoft (KeePassDX)", emptySet(), "46d515d5f41572420cef30c07b526bf2c40fc4a113ef191f4f9df9012e091f35", "7d55b8af210381aabf960f07e17cf7857b6d2a642ca2da6bf0bdf1b200362f04"),
        s("com.kunzisoft.keepass.libre", "Kunzisoft (KeePassDX)", emptySet(), "7d55b8af210381aabf960f07e17cf7857b6d2a642ca2da6bf0bdf1b200362f04", "c810aab7efa4d5ad3fc2941fdf5f99b88a3b73f86219715627edb4dabac541a4"),
        s("com.kylecorry.trail_sense", "", emptySet(), "8a0ac474321efd278ee105bf35f67a264b943fc4d03871a01c95717ad524a262", "afa319dce22c6a8fb3e4d852a2c0df6c07cf995dab2f78331e4bc5b5dd48bfaf"),
        s("com.kylecorry.trail_sense.dev", "", emptySet(), "d3b7cbbc633f7c1be2caa2f75fb072ee9b40fd10faaf9642692b27c4af5ec4a7"),
        s("com.lagradost.cloudstream3", "", emptySet(), "9b4f6c87eeb70b257c7f968e65b15616824bce33e9cc74a07ad3dd26632a1db7"),
        s("com.limbo.emu.main", "", emptySet(), "f78b31e0f5b82f060b4417e7e27ae51bcede4277b6f27a7f4243eb742cc54aa2"),
        s("com.limbo.emu.main.arm", "", emptySet(), "e9486a3c94f51f6397620b04ae41bd6826dbb4d111c4986a39631a4465c218c2"),
        s("com.looker.droidify", "", emptySet(), "b4f1c8a81e4b9f6e02638e93bead56656502c21fb95c8d3ec93d0cdd1f6e0d3f", "ed8859c55af311162658b94af982b9f091dcd27628d4de3486d1217ebf3c9935"),
        s("com.machiav3lli.fdroid", "", emptySet(), "6d8fa0e2d8f4c1d811b85cc733e87d5dac666740c5d73238e2375b81a11761b5", "c5860146138b7799bb9d0617c398c1e5241550f558252a3f97b2a51f15263ef7"),
        s("com.noahjutz.gymroutines", "", emptySet(), "9384205fef7898f2e8f8a5435fb17de97e4a925d78b07299153d05d2a07a8b52", "c50c379b646343cf8385f421e9de27bcbadb29054f8167525237b7abf4a28e31"),
        s("com.nononsenseapps.feeder", "", emptySet(), "a80df8170d6c891ec9a055211df640a855d451052307bf29cdce3fef9afa94fd", "c5eeff22488135ffc2583c3a43b053a161ca869862961ab8534f44c75fd57d97"),
        s("com.nononsenseapps.feeder.play", "", emptySet(), "ac7528541e6ffc7dad2cc7aa5251123193c0092c5b52fc26629d0f7376819d58"),
        s("com.nutomic.syncthingandroid", "Syncthing", emptySet(), "03e717f5b750c9ad44bc065e7e525081776e738b4f9174f7d055355abc5a564b", "ba33356a09ed07fa5c4b1768f709cf5ae7d113fdb2e893fc7ae201db300d459d"),
        s("com.squareup.cash", "Block, Inc. (Cash App)", setOf("Cash App"), "21a7467596c168650fd7b631b65422eb563e1d21aff22dde7389ba0d5d738748"),
        s("com.trianguloy.urlchecker", "", emptySet(), "93d79b1e72d5a6b0bc6811b9bc0a83181c3510d58c11571140ff3f8a63f22174", "bf1b69c14da2420ca72011f72cf4837458ec5d3cc4b538243437bc17c19201c6", "f9a2d8d894fafea14cf605c4d722afd0494d69411f606aaa0bb1f285e7a9a660"),
        s("com.unciv.app", "", emptySet(), "7d6e6bea768161c3d8da8b3fb00def5377effe65dc7268482f8f779bb4fc6e2e", "b9393267bac33779492368ef2419d58e94c57cd25fd1f0a24fdd900998660c0f", "cd16e386469f23988fc9cdeca01bfefbd0deaed13a4907bce76e91acc9662c68"),
        s("com.valvesoftware.android.steam.community", "", emptySet(), "5dff6b05761447a5bdf919ea88fc6fdf20d301e30b2315415c4d368ec0fbda45"),
        s("com.whatsapp", "WhatsApp LLC (Meta)", setOf("WhatsApp"), "3987d043d10aefaf5a8710b3671418fe57e0e19b653c9df82558feb5ffce5d44", "fb920d381bee1b2093f27dc8f13d994da629dc91887d0529b35c9a2dc4f4a6c2"),
        s("com.wirelessalien.zipxtract", "", emptySet(), "fff2ac2bbfeaed303051caf138c14fcd980a926f56296543df05c255fd89a6b7"),
        s("com.x8bit.bitwarden", "Bitwarden Inc.", setOf("Bitwarden"), "24e06c04c208048f19f1c993b4dda4430ea8b06db8375ea0e37b834696b9ac3a", "de6ec91431557995297bf3e65bc80349bc603a04708160618c86bc9994171c90"),
        s("com.zhiliaoapp.musically", "TikTok Pte. Ltd.", setOf("TikTok"), "9041803e91bcb814b4b4399fb5c85a91640b755e5e8ba76813814bf4cf2ab5ba"),
        s("de.dennisguse.opentracks", "", emptySet(), "4774e9917ce05a2071b5c339e8e6faa801bfc91b9dccc4804558cf8ae6555c74"),
        s("de.dennisguse.opentracks.nightly", "", emptySet(), "71c127b42fefa3372eed9544aa2597c8fac4e1a479171be3bcb481de2d95acd2"),
        s("de.qwerty287.ftpclient", "", emptySet(), "942b8b8da846384118ffdb431e2a8db1af41de30a39bc9f240ec7bd9b448fe3d", "ebcda40640f9997623c554a7b98d5a531e625aa135debbcc658aca11d67fd582"),
        s("de.tutao.tutanota", "Tutao GmbH (Tuta)", emptySet(), "b454c176f90a1ea0572987d382723b5cd74f942a7937a2a0b99a368069148850", "fc1932e08464aefcae82597dc0fc9d04c08b24aa09d1f950df20ea81234f30cb"),
        s("dev.imranr.obtainium", "Obtainium", emptySet(), "b353601f6a1d5fd6603ae2f50be80cf301367b86b6ab8b1f66243da96cd57362"),
        s("dev.lbeernaert.youhavemail", "", emptySet(), "1bb4b343aa705f49b73b3ef489c987dd2e2f684cc1b6eb49f625bcbf6c8f01ee"),
        s("dev.soupslurpr.beautyxt", "", emptySet(), "000301cc291bb99b5ebc13be89f08c4603807127b55e21aa1e698b1de6b84346"),
        s("eu.depau.etchdroid", "", emptySet(), "b242e989e401366d0e924b15c9bc66767da74ab308ff21b0ba5033028159a6ae", "b4f88540b92c42151f0f8a66977d1e3254379f4e9745a49e0c85b0f644b18281", "bbb3c58855980054df315bf51c045ff2b501c58706511459fc345327dfbf3ece"),
        s("eu.faircode.email", "FairCode (FairEmail)", emptySet(), "b9d041582af46ee39bba0f2f1829d948ae21ecf7ffa6ba120385d245ebb788ae", "e02067249f5a350e0ec703fe9df4dd682e0291a09f0c2e041050bbe7c064f5c9"),
        s("fr.emersion.goguma", "", emptySet(), "2d39e625cd5145f5409750cdd1b638a60e8267ae9235bf362b08212bde2ba625", "bd431beef83780007568bfc03c32ec96101ad6dd6a8b8e5a05245ec4d9794bbe"),
        s("fr.emersion.goguma.play", "", emptySet(), "ce58f4da7c705bfaa2e5d9cfd75c6307c9a6aeaad009cf3897158a3fe49630f6"),
        s("im.molly.app", "Molly", emptySet(), "6aa80fdf4a8cc13737cfb434fc0cde486f09cf8fcda21a67bea5ee1ca2700886"),
        s("io.element.android.x", "Element", emptySet(), "6a2fdc3148049ce0d5c6e85010723b83fb207d20c7477f5c22ac53c877e92d47", "c6db9b9c8cbdd65d16e8ec8c8b91c831b9efc95cbf98ae41f6a9d835151a7e16"),
        s("io.github.divverent.aaaaxy", "", emptySet(), "3a036c605f89047371b30a78d99f45c5124832352682048c721803b89dee1fc8", "aae0be2a6590403e1ae3fd25dcab678e73f84a50c8ca4eb5727ebbb7f76b83c2", "f8d923a77753b293131125368469d954b65bcc75c4bdc7fb8bba3020461b5747"),
        s("io.simplelogin.android", "SimpleLogin (Proton)", emptySet(), "3ea1be558aba9d0c8caaaa75ea917adba46a5e8bbf82bc7e69486beb7c54c001", "f202306337bb3bc669f7e81d102fd110c48c672ae4563f63b97a53591df8e8cc"),
        s("io.simplelogin.android.fdroid", "SimpleLogin (Proton)", emptySet(), "3ea1be558aba9d0c8caaaa75ea917adba46a5e8bbf82bc7e69486beb7c54c001", "c9fbe0958303d6b96c3fc8a1fa0a78211c71851897bc07863393e76bd84c3bf7"),
        s("me.ash.reader", "", emptySet(), "715696914a35366d98fa45312af96811f7e6de4085b5e4709f4c1e74f8bde4d0", "cef338a474523bdfcf3fb82cbee2d45f6fd9610e95902ba78c8c79a45e102ae9"),
        s("me.hackerchick.catima", "", emptySet(), "62864db787cc31928dc2c114673cdbb017beabb13ba6df6ae5256e738bb953ae", "75fd991bacea848e5abff14a01d9609b7650cf0306b37a60ed5615678cb36407", "d405cd69ede4c22074c328fb825689a84ab3fca4b3fdf0b6cc1333af62c67eb3"),
        s("me.proton.android.calendar", "Proton AG", emptySet(), "dcc9439ec1a6c6a8d0203f3423ee42bcc8b970628e53cb73a0393f398dd5b853"),
        s("me.proton.android.drive", "Proton AG", setOf("Proton Drive"), "dcc9439ec1a6c6a8d0203f3423ee42bcc8b970628e53cb73a0393f398dd5b853"),
        s("net.gsantner.markor", "", emptySet(), "57d106d0cfa8763442b3645ef2741c38bb820bd56fd4612bf40a23b6d998be5e", "9c70033237dc46fe5052e420c665708de8b3105b89842843818981826b7eec9c"),
        s("net.mullvad.mullvadvpn", "Mullvad VPN AB", setOf("Mullvad VPN"), "7be21930c3b4d73906b08930450a1d3afbd22c98d9d8e987df8c1fbc2d0c90bb", "d74ce0e0b29f4d1d57abf5ef7f9a3757e787cca7a6259b9c32bb5bb18e3463bd", "e1b66af1ac4869a33b091f81dcbd577bf8dcfe9125ddde3381bfff91813331ec"),
        s("org.breezyweather", "", emptySet(), "29d435f70aa9aec3c1faff7f7ffa6e15785088d87f06ecfcab9c3cc62dc269d8"),
        s("org.briarproject.briar.android", "Briar Project", emptySet(), "501ddf14a6ecf904fb20285c56a565cb987a867f91572ee33c2d43771cca4e37"),
        s("org.briarproject.mailbox", "Briar Project", emptySet(), "acc4dba48bea4c14df80361a68e5607c0bdbe4ddfafff60cf5ca6c09190f6b83"),
        s("org.connectbot", "ConnectBot", emptySet(), "08789bad18ce8ec7b6637b5e70245a763ae5024f4d49ac85324047fb06b5da8a", "2fef9cfe29bee1932061a81bfbb8b57c5c658854b82cc97bbf265265ddb2277c", "aa43746a46127842169f8176412a1f4b1b1e2f8ad9e15aba217c3822dbeb2d5f"),
        s("org.cromite.cromite", "", emptySet(), "633fa41d8211d6d0916a819b89668c6de92e64232da67f9d16fd81c3b7e923ff"),
        s("org.cryptomator", "", emptySet(), "f7c3ec3b0d588d3cb52983e9eb1a7421c93d4339a286398e71d7b651e8d8ecdd"),
        s("org.cryptomator.lite", "", emptySet(), "f7c3ec3b0d588d3cb52983e9eb1a7421c93d4339a286398e71d7b651e8d8ecdd"),
        s("org.dslul.openboard.inputmethod.latin", "", emptySet(), "735479eff875f0f42bf612528589ca57e6fceff91d196dc2234fde098263b89c", "b7a348d90170d35f056aa1c99b49087f1752560a28af6756b17ee112c4ca1d89"),
        s("org.fdroid.basic", "", emptySet(), "ef7f822b7653e2011cb8c5a7fc99e8d2ade1717e539ca56d6456295e3bc07312"),
        s("org.fdroid.fdroid", "", emptySet(), "43238d512c1e5eb2d6569f4a3afbf5523418b82e0a3ed1552770abb9a9c9ccab"),
        s("org.futo.voiceinput", "", emptySet(), "0fc84abbfb3710882e0d329835e7b3c16b2db836882c94d3b2b8a0bc5b84a943", "743fad5864abc426500b2dc2c47c8ad324cbcd16033f8016994841356374f995"),
        s("org.localsend.localsend_app", "", emptySet(), "3220c353a73cfbd0c2f3052471c445324cf452bcba26de1c473a52fe5c44e1d6", "bb3ee28239b1418af16ddc647d5a948a573c2d136d2b74bce47e9d8e2335304e"),
        s("org.oxycblt.auxio", "", emptySet(), "65b3e62a2b57bf73235be6d2d42ae546fcb02fd17f62cd14500d1c412a285972", "da84e2534c1acc0b6e4f57dedb640d4dc893f5bf4137a2e1ecba87adf825ba44"),
        s("org.telegram.messenger", "Telegram FZ-LLC", setOf("Telegram"), "49c1522548ebacd46ce322b6fd47f6092bb745d0f88082145caf35e14dcc38e1"),
        s("org.telegram.messenger.web", "Telegram FZ-LLC", setOf("Telegram"), "49c1522548ebacd46ce322b6fd47f6092bb745d0f88082145caf35e14dcc38e1"),
        s("org.thoughtcrime.securesms", "Signal Messenger LLC", setOf("Signal"), "29f34e5f27f211b424bc5bf9d67162c0eafba2da35af35c16416fc446276ba26", "4be4f6cd5be844083e900279dc822af65a547fecc26aba7ff1f5203a45518cd8"),
        s("org.torproject.android", "The Tor Project", emptySet(), "a454b87a1847a89ed7f5e70fba6bba96f3ef29c26e0981204fe347bf231dfd5b"),
        s("org.videolan.vlc", "VideoLAN", setOf("VLC"), "7dbd54b214eb5ee9c0f22f97ab9849aa9686f4153f32f4696b438eec9b787a0a", "80535be61eedb9a03b0476a6f493d496c3498770404339ea7a8000f5e61d22c0", "c8768d2cea0c4b622e419b4b4715981946821e4ebc035fb41776cad395a7f68e"),
        s("proton.android.pass", "Proton AG", setOf("Proton Pass"), "dcc9439ec1a6c6a8d0203f3423ee42bcc8b970628e53cb73a0393f398dd5b853"),
        s("ru.zdevs.zugate", "", emptySet(), "74dd42517d0a30db4e131dc3ffd1cf11d0fd95753c7d27c3eb332ae05992dd0e"),
        s("tech.ula", "", emptySet(), "3a19dd7d2381c9414f70645cf0baabebcb0a743f1eee070d619b0ca179733f9f", "92832ae77956ed9afce3db0ade44ab88dd02be84de9af7c33b949829ebee4c74", "dc281010fdac57c7c4d39c74cb8c8b2fcca9428d164e438f7157b5e2066c11a3"),
        s("us.spotco.malwarescanner", "", emptySet(), "260e0a49678c78b70c02d6537add3b6dc0a17171bbde8ce75fd4026a8a3e18d2", "793660516b62ae8deba66d5e5e4244e0931749ab9f48575b501244ceea858a84"),
        s("xyz.blueskyweb.app", "", emptySet(), "40058ec68a355521d08df24998cf99a71491335c65d75885039e80c025aaddff", "c14d3c6bb5d6d9aecfc50bbcc19b296dd4e6874636d54c1a641c1408bf7ef962"),
    ).also { entries ->
        require(entries.map { it.packageName }.distinct().size == entries.size) { "Дубликат пакета в каталоге" }
    }.associateBy { it.packageName }
}
