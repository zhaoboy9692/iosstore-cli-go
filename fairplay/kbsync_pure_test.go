package fairplay

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"sync"
	"testing"
)

type kbsyncRefVector struct {
	hw          string
	dsid        uint64
	arg2        uint32
	tx          uint32
	kAES        string
	kMAC        string
	blob        string
	customNonce string
}

// 30 synthetic reference vectors covering 6/8/12/16/20-byte hardware IDs,
// DSIDs across 1..2^64-1, tx in {0,1,2,11}, arg2 in {0,1}, and custom nonces.
var kbsyncRefVectors = []kbsyncRefVector{
	{
		hw: "112233445566", dsid: 1234567890, arg2: 0, tx: 1,
		kAES: "c48135467c2942a8f71ed147d0c54631", kMAC: "c64075e5e286ffb2860315e0aef8226c",
		blob: "000400036fb75f772c9544fa435920f29888b5776d3760021f4dd5fd9c43491b8561831fe14080a0440026b5c8732985e464d0001c8df5e26ee5acaa2d517522a5ebe8fcbbbccdfa0cd0224b5bcd1afbe8c963c6611b7e2eb62e6f200fbb21fc426241ecf7cda67f9df9007b4b731809816e1b2869cc476d8ec035aa2c5d36017eb041587137278b9c0b6fa1dd0a0add14953686e79d2ade4047e4301d72a58e565c2febc08e70a398b195ad4c79f24b43a27025e17833972e164d68e667b8ac59f1cdbd973e4e9db07b2d95183a07be25827a6c",
	},
	{
		hw: "112233445566", dsid: 1234567890, arg2: 0, tx: 0,
		kAES: "c48135467c2942a8f71ed147d0c54631", kMAC: "c64075e5e286ffb2860315e0aef8226c",
		blob: "000400036fb75f772c9544fa435920f29888b5776d3760021f4dd5fd9c43491bbf039ef5ddfbf1326a4ccd1174b0a0e596ef5fad1be66e34642c32f92c26361445fc5a0c1ec64fd97e56162c52c33687bdd28af5c8b0653bd925f21393812bb46134a27b99fe219df8a82eec83969f194b84f22a06264c3058a30fdd5022c67ee187f038dd0202a516ace0efb740320004f09773a54ab0e40ac2dfe46ce57003dba3b4ec87a10964cc10bcba7572e4ccbdece8094601153508ff11b48b2578b6111fa241fef98a9d71743c43a7910d82a6952781",
	},
	{
		hw: "112233445566", dsid: 1234567890, arg2: 0, tx: 2,
		kAES: "c48135467c2942a8f71ed147d0c54631", kMAC: "c64075e5e286ffb2860315e0aef8226c",
		blob: "000400036fb75f772c9544fa435920f29888b5776d3760021f4dd5fd9c43491b077f3385f52129fc5b2137dba6fbc18483243b4ea3edd5a7673a5b5d3af29b2d537f421b904e8b9c9e70daf5be878dcf000c548c8bea7cb7d9cbc2be02f4f40ab4430284f87f9efaffaf6c9fe2c03a794d4f076041ad68b748ae7f73aa53c2b0fbcdf6f1a6b7987006d2772c8f99a384aab1d7c1fb4ca92d4daf3ffec4bdeb957a2616504bdd4a869c0e0da53477023cd24266984533de14b9b34bdd21187241eaa883f84e0d1a7f4fb29e9e8bcf522b29b13ca7",
	},
	{
		hw: "112233445566", dsid: 1234567890, arg2: 0, tx: 11,
		kAES: "c48135467c2942a8f71ed147d0c54631", kMAC: "c64075e5e286ffb2860315e0aef8226c",
		blob: "000400036fb75f772c9544fa435920f29888b5776d3760021f4dd5fd9c43491b565d0d83f1e6267f449734a570b9ff457b1fe98e632543c0163090d0ed63609f833535fe4f05944a9e00f9af9d4f37041b810a8239b559fbcaf09afe43cad6f9ef6878342a26d6c1f9a762b0883c7c542c8958e51b0bc3355b58e92ac0bb818baa9d929ad05b1b3a831d56b4757190874fc39bf03af0363f97d4debc2de40ebff61905a3bf6b7ef5d4053ce086e9e51049010a8fd59822164e5fd8ebff8f9a8fb4d88cf0bbaa2b78c0bbad97f21991bdb163baf2",
	},
	{
		hw: "112233445566", dsid: 1234567890, arg2: 1, tx: 1,
		kAES: "c48135467c2942a8f71ed147d0c54631", kMAC: "c64075e5e286ffb2860315e0aef8226c",
		blob: "000400036fb75f772c9544fa435920f2cc07c299a664829efe649c4976308445ed1a9bf7c1950f784c0ffab60084e46d2597a4d4935a0844109b4033bf210f652f86d8bb3be3487c699ae86c359085ef613698188057ef5935e827611ddbc27f7f74f91ae7a7058a383f3d34617d6c55f082998ed53771944e4139a1bf1b8f066fdc6b4ef6ec47d41264e2efce92c46bf84bb952be001e81729f6497c8dc7ae8a5cfeb0f5bb44d62166dca50a39c81d3a31920eeff7e67b80c70c1aa7a7d4b6082d99378b71d59714b7dc918b2f1b67e4295f1c7",
	},
	{
		hw: "112233445566", dsid: 1, arg2: 0, tx: 1,
		kAES: "9687847b808ad5926bb5c1b91ca2a55e", kMAC: "9446c4d81e2568881aa8051e629fc103",
		blob: "000400037eb7bb06a64c1f6e170536a5cb99e2bafed8ff75dadc506edf78a016948110bc67ef21298a6a1d788c559d9805b333e00a3857dc48c97d0ae9b0e67a7bd33db0c329a127d302188de8dc7fa6cb1dabc99e05878d527e783281b5803a70e75b269eca75b91afd1e13a7f222cbfa297ffa33e34330051733858a91b76997038fe94715e99e99cef8470a2e805b6289f39e09e2dc9ff96d084415d3c8cb532867ea789f56dc7771c11b202b831aa3971e067e2544876a74bcd55807c44ce5c6fabe97aa37d8e861eb7a28dafbab31ee5411",
	},
	{
		hw: "112233445566", dsid: 42, arg2: 0, tx: 1,
		kAES: "524bdc148ae72ddd2a919180cf261382", kMAC: "508a9cb7144890c75b8c5527b11b77df",
		blob: "00040003a6165c2057c942b18dc699b44d79b2a0c68414c931f83e205abf2926ebfa850bdc31ccc2e645bfa52ab7e708b92e06a04013ae71282fcaa2e810e1511620dd0fda4599d16ba4a10d2b6877f75812b984748cebf1f7a8a6f138b676a57ac150f6b471ee53eecc0ef81335b2004afc0975334bdc3cf8499a80e5975b456a19033120f092f5f09adc5fd44727b9958e60f4dca2b97b149c2b1174717a28d15b1dad655ba6a36e21efd8687a5fe427d48769d5e59ecb33c74b181ec9b6d66ab38089866385b41877ee4d19d8c99f41589227",
	},
	{
		hw: "112233445566", dsid: 72623859790382856, arg2: 0, tx: 1,
		kAES: "ba27275d7add66da3a0b1a46c517ca89", kMAC: "b8e667fee472dbc04b16dee1bb2aaed4",
		blob: "00040003dd5cd21563ec740b065fcf35167544e8264931179e8cffc627e2ec239e43e744570c54567df3d4e70e09ed693af610e5385d2559fdbf99ce4ec258d19b220f343f614fa4d746d5ec944e7a6793572ae59a7d6b700daa65c817d213fe81bc1471a8c15a8f8157a6db106e6e143542b5e36599ec44c28e52ecc72bd7c16b9a4aa3989522a5e3456828c08aeafe3f2807865d527577d8af62688c05b020e29b1e0d7853a5530faa21ceeb83901c8419fd29904015b1804e8a0d21ebe1ef67b4aa3478ae0159a06fc6e432ba4cf7f75f2ca6",
	},
	{
		hw: "112233445566", dsid: 9223372036854775807, arg2: 0, tx: 1,
		kAES: "d2bd008427d3245ac89eafe30195a382", kMAC: "d07c4027b97c9940b9836b447fa8c7df",
		blob: "00040003ba27d4e041463e2f26bdd3d4d2b31bebf3ea0d6b8823585ebf207af8af8b97cae02e17c6a2c0b11dc1ff932bb7bc22c79dcf71a43edf99d2445314fac76197b9880033bd28ce23cdd5fb4bee092384fecab8b5cc70008ceed670da96a4fe4619dd5dae1c1ceca189b8a5507df60b9536f5bbf96dd1b8492a98554a644edd3a0646572842f166086c8573e1ac18e5c549998122001421878c0bab45990954c6f7ea492128853601c0fdfbd591c53e46bec58cb84fdda1d48f4debed0daa9d89b4d1a2d5e5846377d84fca8a1bebe57ec8",
	},
	{
		hw: "112233445566", dsid: 18446744073709551615, arg2: 0, tx: 1,
		kAES: "f058c152241aa66e4d4804b9b21c02f0", kMAC: "f29981f1bab51b743c55c01ecc2166ad",
		blob: "0004000333b05c4cf9c6262b1df3b77c2e5e01b725479d602fb24c422d00efc3e863c3b02a46f4e41434fc8c95048eb34c7cb49428617685a9aef771177102376d2cb1c1661455171a88ecf0b38f4cc25d776f70680c6b1d657dec1f8fe15927201bb5435c03b256b2bf492b41a0dc8d7a79c64229a9fb9be0b7c2597eab6fa817b9ddb50d84e410bac21d1454b970c2f55c9e0288f255d5b41fe9a1fab854dccbf303dc20acc20e942c5f3a7abc63384043dbe3b3a816b55f70c64c2ae68414032b054afcf180ad2d3c403a7fc3aefe4115c5c0",
	},
	{
		hw: "aabbccddeeff", dsid: 9876543210, arg2: 0, tx: 1,
		kAES: "66406c5463477358c35ee2bdc30710fd", kMAC: "64812cf7fde8ce42b243261abd3a74a0",
		blob: "000400032477473302a0c5c76c1dfa49f9ad63e8dfbc79e12647380d37bd736499d6162e446ee132d6953672ca27ebd7c714698ec5ce268b3b2d10d2957ecc4c71d175d27554e9147ffc95c051a38fbb655289da4ab89683cc9ad22e76136a0a7aaf3cae659f115ed01fc077bb24bbf36530ca7d51983cbd3d004790421579d9d87b612631eacafce6b2613a7978d5ebb9929836820abd7c64901b8c99bfa21a75333b5b96a46a0ad07614d701d6ecc52f1143d6ed957e91311bc1e4a7a0b7c7325327905e21f722e80d767d32ff5a829e3efad9",
	},
	{
		hw: "000000000000", dsid: 1234567890, arg2: 0, tx: 1,
		kAES: "e9052fafae26a3967decf06ec6a14cf8", kMAC: "ebc46f0c30891e8c0cf134c9b89c28a5",
		blob: "0004000326ddaef2166dfe510502a7b8aadcf78b08370a8b04ec4fdb4fa781f6f674756e85177d336c632aa2d5d55e4a3000d88cf3ea32c935935e25a955c22c0cc91868fa4d4ca732330c466e988b0550c5a1ec5c16fb6b469d2c1d4f9ecef4882d3b709398350ec7a19d375b53847afe0f5470a5720fd65155233f23e80e2f1263ba7be556e1e450f54f37ae2034978e01f5a8545092074d7a0ebee7e1232aaa3f978eafffc6482ba1f5d1170d57b1303b05f94b53966bb7ebf936ee5cfd0c72babd10cbd9f4b0db7e50dbbc8e84a2d7a88dd1",
	},
	{
		hw: "ffffffffffff", dsid: 1234567890, arg2: 0, tx: 1,
		kAES: "3d70ee6e8bc7414891d66a64d5ef120b", kMAC: "3fb1aecd1568fc52e0cbaec3abd27656",
		blob: "0004000326ddaef2166dfe510502a7b889d5c67aa35e3e773ddc37fa0b402d715b3efb3bbb09f5a7f61b92120bc98fad562284ad8a6a1443a85c006809782e17a7c7613194b2079beaf47f6dd5d9157de96220673f64ec6944bdb1a45773ca2554df128ebce2ed70975ed16bbf0ef4954140717398877d0fb974399cead607ce141bddb931d0f432989aa7857368b23ddc680007761fceff062fbecf90dc563cd15b85dd247d4622adfed7840e283a0a329e093b89e29d7330c68a9f014ff2d4a13818e0f1b6ee0d85ecf1a756599e7d26bd3830",
	},
	{
		hw: "020000000001", dsid: 5555555555, arg2: 0, tx: 1,
		kAES: "a0db8d86b1846f0d84a41233ce6f6983", kMAC: "a21acd252f2bd217f5b9d694b0520dde",
		blob: "00040003c21e5b9d81768099882f2d163ce8cd46896e2eb5d3e3ed79b544c7b13409e3fea2a5f74eea719d33fb6d5394e2b6de51abd18fd6d8ed878886507d7c7e757f33fdff47edc81d9d3cd9688ec4ffa1ad0bb564656be0300fd1ff18314cac0392fad80e4f78888a1fd6d8a2df32fe8a91804ab279e3fbede39ce31d1d94869dbf4fc8b9e6395c4aa322d50f9e737982a86c85d64b2f58c4989cf39e1a0fd2aecaf015f93f0bcd7c815713a58890e12306ce3d76218616dc0903badbf44c2ef4dd58e5dbb572e6e5aaed8783a0264b8a6b1a",
	},
	{
		hw: "0102030405060708", dsid: 1234567890, arg2: 0, tx: 1,
		kAES: "aea8609d5a4d133d06c023ac27ff16b4", kMAC: "ac69203ec4e2ae2777dde70b59c272e9",
		blob: "000400036fb75f772c9544fa435920f2d6725e453d9968d49e1c2f6349ea5f130bfc1377feeb2724253a504b211269f5a89eb5cae36088aa4cbf870577f51df6b8fc3da63b4c183a6a10ce9dad60a41b28af022feb07d936a40a0333872f38d26c5537c71b3b08dd6d5c3434836615286030ad677b70831ed4d57137f5187023cb9b53443b8ce26230adceae52ceed3fb105496bb96a39cc8e3c6d3de6686907bd9ff3174eae11b4ef564eeaa0c1f736edd9a01d1c09c7197d783a509821c1bcf2fa93a4e856eae48d5d12e3f5695f4728d8fb26",
	},
	{
		hw: "102030405060708090a0b0c0", dsid: 1234567890, arg2: 0, tx: 1,
		kAES: "21e7764e290f50b2d8b5790c72dea845", kMAC: "232636edb7a0eda8a9a8bdab0ce3cc18",
		blob: "00040003e440a5f20d1d502b8476bc9e11acbc406ecfc2df8abec5ad0208400e95a7493360171736b53c396d581eb7685b3312878c91ffa6b71fc5ef757b83620d3f69a7a68f42d4098141299c6721b95e72230ad34d407577251c1cd9fce97d33ddfbce5e1f5a02f8403ea1366430c78bb4f84398012229562fd99c1a8acd2e76f1ea921ceecde831a247b90ae4fd9da59c9310a3ac51c033b18625fed1dd07dc3a0f61a558859facfa435e4ca34a140634401a830cd468d0ff1cbdf3199ebbbda15b0643e97ad40bb2ea4b93f609f378ea860c",
	},
	{
		hw: "00112233445566778899aabbccddeeff", dsid: 1234567890, arg2: 0, tx: 1,
		kAES: "116e8708d50504959c9e38c0e78afa6a", kMAC: "13afc7ab4baab98fed83fc6799b79e37",
		blob: "0004000326ddaef2166dfe510502a7b89caeb28d91602562322665f95358b5f90145e12ba1bc958d1c3916186b213d0679b84dddc038030195ec282dd124f5d614771aa4e00cf5e12c3591b588e5aeb9f61fff4d1002088956d15dae491e08b5cebda90bf741de4b2d2a5346ffdfc8c83b5d3d189e988a8410b2ec221a2baa897ebfc5a9a2a2a3eaf2f7d7ee26a5eed5bdc6debdee83173590ed779d060f96e14ff2a3b13af815d4b4540699a3d66c61c521e89964ca8b6a11cc4f01102cee54b25b7aaf455cd9c166c30d1bf5999e80c853f684",
	},
	{
		hw: "fedcba98765432100123456789abcdef", dsid: 9999999999, arg2: 0, tx: 0,
		kAES: "d210639286da8ac4a19d4322e3e9dfc4", kMAC: "d0d12331187537ded08087859dd4bb99",
		blob: "000400035de76eacc83c6984cb1873cbebd64a161782b1501209ceeb9b7b527202ede8cdd027b412190e470b61988d8be33f423bb46cc1c15a1d88e2b7ed59eb0ad65b7128f2cebd99e08ef658b3cce09d37487b318b8b7e21e5ab28d34c2abd31f9e9df0ac5f2c917862d6690cce38369e07533a9c1679f7ecb16b27c82230bed8a11447bb4fada42240cc6f6622e8ed5952456aa25ce151caf0cbbbc95b7e2f1541c4aa44f14645b93706ebc56ba71f66aa1f0a4d57735f9c965b0166465f38575d577aba9d248957baa1bf24181de978c4486",
	},
	{
		hw: "00112233445566778899aabbccddeeff01020304", dsid: 1234567890, arg2: 0, tx: 1,
		kAES: "972b700f6401f9aceddab3c2702822ef", kMAC: "95ea30acfaae44b69cc777650e1546b2",
		blob: "0004000326ddaef2166dfe510502a7b81f2b88d054b1f0ceeb4863d62771283c3a0a4f0c9b1d8c1e71b5168fc45bb39b914dd208517b2e082630e2f5bcdfef6ceb46447aba312eacab141860c6ccaa0d4b89c2119e644b6905dd0123654b1bdb7f40c25446fab690341f1e54a20e98ce6ccbeb5dd40003b16df27649bafb102f948d8ce49bf39d440004aadd407ed716d0a7f0612ba4d89870f8738d2b1d9423ef8668036386c78f2bb6156002b011ba1e018357fe0c79d25ba6818b9ca1f88d12468b403e2ef1ad7c2c1c6b3d556df4ee5e6db9",
	},
	{
		hw: "00112233445566778899aabbccddeeff01020304", dsid: 1234567890, arg2: 0, tx: 0,
		kAES: "972b700f6401f9aceddab3c2702822ef", kMAC: "95ea30acfaae44b69cc777650e1546b2",
		blob: "0004000326ddaef2166dfe510502a7b81f2b88d054b1f0ceeb4863d62771283cdee06c8d10761764f053c49e92336c69b12e9f2906eba55bd8b83b1a56041b6e5890ce4aa86431820ed573975466dca4c000a99a88497f3ac189c5f50aad972604423f4fe50b7cef957d31326b1f9c82ba9fbab3e5346523eb447a2da98ec22eff2804c2c401c6129fe48858e58cabe0525345e2589dc7a4d4cf5cca3a866bd5229d11186a098c9c005c049d5d9360f0c05b159d753d41ea57b9853c2ced93f837aeea44bb5423327febd12637530e19fb8bc72f",
	},
	{
		hw: "00112233445566778899aabbccddeeff01020304", dsid: 1234567890, arg2: 1, tx: 2,
		kAES: "972b700f6401f9aceddab3c2702822ef", kMAC: "95ea30acfaae44b69cc777650e1546b2",
		blob: "0004000326ddaef2166dfe510502a7b8ee3888a3ee0aeee80e671bce8d419a3904acdeaf60af1dc80d1c141e58b8505fce7d6d30e1e7471e7161f120b024e54241f86310f4a7ebb53eb5ed75cd4d0031f4a52d6e8eb9d111b7f802f077db0026a5466c6612cf3373e17d2cf80677c795cc1511af20b7f205e5edfe4567dc5651c27907e5a23e8eaa0589fa43590447cb473a9e982b6b1d3b4980b619916ed84847b111a05eaa3ea96947a4ded1fc0391d2b50ae4c5b15bbfe399f69fc5c3bea436bf3a69d504c2f07f477e2970b267a4f3a350f3",
	},
	{
		hw: "00112233445566778899aabbccddeeff01020304", dsid: 1, arg2: 0, tx: 1,
		kAES: "7053b26d437bd96a2bc6e3bf1fa2d36f", kMAC: "7292f2ceddd464705adb2718619fb732",
		blob: "000400037409213f60c03215028c5af59d14ca17b968cc68e9314c8e6842d6d8de8f2aad744772eabd2f56691b0d2518bcfebaaf7b9b1985191abd21a6318b2e0e4c0b678bbe3d176d05f89b79a54493bc217d3a902ee3366c70020f43fc5316fa015cf76521eaefcddea6b84fc3c8997a580ca3ccfacbaa59c1225d6f0f23fa51abf56b64e258e1725b897e46629a4157371dbf122255990f32f778a3f1d7cd0980337e4dd4848c1211df27b5225443fe7fb78460572ca4fc1cb19b3e8ecd3d1ee91442154d5332a6ae373bd8d2ea7576337051",
	},
	{
		hw: "00112233445566778899aabbccddeeff01020304", dsid: 16045690984503098046, arg2: 0, tx: 1,
		kAES: "3e1d09ab1258ad5a8b6e262e6a2451b6", kMAC: "3cdc49088cf71040fa73e289141935eb",
		blob: "00040003326afb2ac8053b3d76cdeeffe9d4c3e9efa52824fdf5102693a9710671ba55f38aaaf3a0a20179f006b8f7fdb91b088ff5656ef0845f1e4f0c82066f92fd0281a69aff978ee968b34dde0d241d8eebb0d645aaff4d1601cc115a47934c714aad72d099f8e0ecf21ec56c409263355ccdc3ba8d206e171c6ec5f3cab697d71270f0624c60389a26bb49cc9b09d1f4d3374de630415f971473380c51b4939665532bc0fb0e841c94bd509947a5b190839e7e78e39c56b52b1a7df23b78701dc4175fa47e2516c6c9175221075b3b27a51c",
	},
	{
		hw: "ffffffffffffffffffffffffffffffffffffffff", dsid: 18446744073709551615, arg2: 0, tx: 1,
		kAES: "bf8b28164fb2e57d991ed3d6c87ba69d", kMAC: "bd4a68b5d11d5867e8031771b646c2c0",
		blob: "0004000326ddaef2166dfe510502a7b8957987afdf5e46044942d43d45eab23d743dc84312ac42605b62b133b41613cbbab74f31696f3704dc29c45a9f5de77ee8377d57641e8a6fa0484f29175b072633efc4eb4e65da5534014db8b0d4a8727a91e57ea825e31807daa0dc6ba9755988c692559df02b7ed502ab5e039592c956fa024222c7694d224d53073cda79464c8008578ff46ffe961b2437912f5ef4bf7ce9ef525634f11a9789fcd31ecdfb716c19acc781891feadddc98c323d8cc2fc78d8117230b9f1ce54b6f494140d38804c437",
	},
	{
		hw: "0000000000000000000000000000000000000000", dsid: 4242424242, arg2: 0, tx: 1,
		kAES: "b0d4d9130ca84f4e6cbe329b7fe6318f", kMAC: "b21599b09207f2541da3f63c01db55d2",
		blob: "000400039f1169964d7d9c7e831bf4ba508836ed0f2f1c89eb9cc8a674158fff2fe7bcd3f9e9b0f4c56630b73dc3a1e9e57a2580e76d8e9ed8ce73648743d8f7d4cd59ce5aee3a066287770b7984bb6327ea211b39757a743077025bbd692e841962a3f7e10ebc5a18a946fb44b8b6eeb68177cb7f3f22981398b4b6f85630972f9041aff4b4f2a35234e13ff69e6960045abe4b96ad017127750221da897efec10367c9eb13fb1087ce3db7bf8e9739b7f2f6c5ab946b80694acd8695d5c1fb364204449c9b8950cd1a711f478d560422857db4",
	},
	{
		hw: "112233445566", dsid: 1234567890, arg2: 0, tx: 1, customNonce: "000000000000000000000000",
		kAES: "a44634a0a343e66b227afebec92b8a75", kMAC: "a68774033dec5b7153673a19b716ee28",
		blob: "00040003000000000000000000000000dbfb57816bccd1c0884036c8c9ac5de56b1fa1ee71e7902aa4a5a62956e93a3281d51594d02991a681df67c73d2c0d45c8990a1f26feaafa4b922d5010ca150077e7c53c8ebd3bd219e480c4386dfaaa05bef6abbb5c8daf0344e530f5af09d4cad0e9d3a4cf5c7bdb7878b5ab2d58550cd857994a859a7a73ff7f81a1c5f2e35973f80366af5e766e20fe3c35f3c9f058b42dcac1a66a495191fba6338b5af9d6ac6de8715e443f393a914595ab9550af71b1ec36b59e024a14d969939ee02f2d595768",
	},
	{
		hw: "112233445566", dsid: 1234567890, arg2: 0, tx: 1, customNonce: "ffffffffffffffffffffffff",
		kAES: "327fa014888cf6679b7944a4f69bbbf9", kMAC: "30bee0b716234b7dea64800388a6dfa4",
		blob: "00040003ffffffffffffffffffffffff59db68206c68311111dea7769fdd105f2cfca1b555fd35ca106b18f4a5977f7fffa395b0a8a2296a138023f80d80bdd0281c84b62df5625171c8c6dd0bd793ed06e7facd0c0418993c6acc0b1f991e73425fdd87d13643dff7144b50ab207f95455ea51d21720ff989f10cb17cb0e85c2ff9748ea0c2b70bd9d9d405b1d10cd957821c3a898652df1684519971d7bae4570c28c92dd80d2b44d398a85ddc0dbd4bc47b5beb855a66c0d5202be65b75919c240851b9484f0dbcf3c89ce66ea6b8626d26c8",
	},
	{
		hw: "112233445566", dsid: 1234567890, arg2: 0, tx: 1, customNonce: "0102030405060708090a0b0c",
		kAES: "44a1f0638ec32c4057c3e1c2de07ebaf", kMAC: "4660b0c0106c915a26de2565a03a8ff2",
		blob: "000400030102030405060708090a0b0c278a049dfe16b1f8698140a750a872a11cb5da2bd4fa30332a502c6a41d4e3aa87c58206ad3f221eb6370dfbf6f1d5fa08cca190f04e50120366aa0533b1d3138ba2e7fe90236f1c02455410b09778903acb6fe1072da612cd0a642fc25d6927fae13635795850bef2b0b53263426d21e2864a03f7b25f84bc471fa7827211ca8c3d0a187b907f0b3ea567f5dcdfd22488b8bbb8e6b4a1079893e778fe74dc8c6ec862cee4ea80226f342c947cb4d9fe703246863dc6814a8c03068d0ca9514b07cb298c",
	},
	{
		hw: "00112233445566778899aabbccddeeff01020304", dsid: 9876543210, arg2: 0, tx: 1, customNonce: "00ff807fed123456789abcde",
		kAES: "9b2b438e05e5541e98818875b27d2f00", kMAC: "99ea032d9b4ae904e99c4cd2cc404b5d",
		blob: "0004000300ff807fed123456789abcde39c8a723ff39bc4d9e6562fc422893d4b6b8cf93f9f8117f711d45f0b1e01af580918dd44d89c301b5c5d91e440a9dd6df47547319ebb50dbbc7e7e6626263ca45f4259960d33697a541a8e62837357247ef666949bc628e858ed6b9e72a532afb558ac2137a41c6f23c0632ece00cfea62dc5df95912a5c03daab91f4ce90ad5bb7cc0e0994cf3ab948d60c6633f619f5543a2df734e1f34f1e79978b13cca00a12b06aca0b910826524dcab4cea06190e7c0e1f83d06330a89adc2d9c33494aec07e64",
	},
	{
		hw: "00112233445566778899aabbccddeeff01020304", dsid: 72623859790382856, arg2: 0, tx: 0, customNonce: "deadbeefcafebabe01234567",
		kAES: "577928322555662134c17788644a0cb4", kMAC: "55b86891bbfadb3b45dcb32f1a7768e9",
		blob: "00040003deadbeefcafebabe01234567d0a31582f574cff42431aff5b7ee5377dafc4b8f967321265c046e8c91af1ebbb479203a445b1cba6f7b53e89c45665e713a4cb7a1bbc731c9faa1d50cfd42ed1c148be03d57578527bf5eac1fd030ff382687e4774d7917cdad960a302f0382754b81c3c4a5b0f86de308f5e3223f3f28d3bdd4c5dc55ef357aeeec744e27bfd3db26e9f2ae47e08bb89dbc54571ee52ae3fadbe1c070fcfdeb29db7631efd668cb97580127ce4478f092f0a9e6041f5ce4507cd98ed467ed73fccb0fd77f7c343cc9b2",
	},
}

func mustHexBytes(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex decode %q: %v", s, err)
	}
	return b
}

func extractPlaintextRandom(pt [kbsyncBodyLen]byte) kbsyncPlaintextRandom {
	var rnd kbsyncPlaintextRandom
	rnd.TagNoise[0] = binary.BigEndian.Uint32(pt[29:33])
	rnd.TagNoise[1] = binary.BigEndian.Uint32(pt[37:41])
	rnd.TagNoise[2] = binary.BigEndian.Uint32(pt[46:50])
	rnd.TagNoise[3] = binary.BigEndian.Uint32(pt[106:110])
	rnd.TagNoise[4] = binary.BigEndian.Uint32(pt[115:119])
	rnd.TagNoise[5] = binary.BigEndian.Uint32(pt[124:128])
	rnd.TagNoise[6] = binary.BigEndian.Uint32(pt[136:140])
	rnd.SessionID31 = binary.BigEndian.Uint32(pt[50:54])
	copy(rnd.Salt48NZ[:], pt[54:102])
	copy(rnd.Ephemeral16[:], pt[144:160])
	return rnd
}

func TestKBSyncPure30VectorsFull212ByteZeroDiff(t *testing.T) {
	if len(kbsyncRefVectors) != 30 {
		t.Fatalf("expected 30 reference vectors, got %d", len(kbsyncRefVectors))
	}
	for i, v := range kbsyncRefVectors {
		hw := mustHexBytes(t, v.hw)
		wantAES := mustHexBytes(t, v.kAES)
		wantMAC := mustHexBytes(t, v.kMAC)
		wantBlob := mustHexBytes(t, v.blob)
		if len(wantBlob) != KBSyncBlobLen {
			t.Fatalf("vec[%d]: blob len=%d, want %d", i, len(wantBlob), KBSyncBlobLen)
		}

		var nonce [kbsyncNonceLen]byte
		copy(nonce[:], wantBlob[4:16])
		if v.customNonce != "" {
			wantNonce := mustHexBytes(t, v.customNonce)
			if !bytes.Equal(nonce[:], wantNonce) {
				t.Fatalf("vec[%d]: custom nonce mismatch", i)
			}
		}

		// 1. Verify KDF: (hw, dsid, nonce) -> (K_aes, K_mac)
		gotAES, gotMAC, err := deriveKBSyncKeys(hw, v.dsid, nonce)
		if err != nil {
			t.Fatalf("vec[%d]: deriveKBSyncKeys: %v", i, err)
		}
		if !bytes.Equal(gotAES[:], wantAES) {
			t.Fatalf("vec[%d]: K_aes=%x want %x", i, gotAES, wantAES)
		}
		if !bytes.Equal(gotMAC[:], wantMAC) {
			t.Fatalf("vec[%d]: K_mac=%x want %x", i, gotMAC, wantMAC)
		}

		// 2. Decrypt reference 176B body and validate fixed schema + extract ephemeral fields.
		var ct [kbsyncBodyLen]byte
		copy(ct[:], wantBlob[16:192])
		pt, err := decryptKBSyncCBC176(gotAES, ct)
		if err != nil {
			t.Fatalf("vec[%d]: decryptKBSyncCBC176: %v", i, err)
		}
		var zero16 [16]byte
		if !bytes.Equal(pt[160:176], zero16[:]) {
			t.Fatalf("vec[%d]: trailing padding block = %x, want 16 zero bytes", i, pt[160:176])
		}
		if binary.BigEndian.Uint32(pt[8:12]) != v.arg2 || binary.BigEndian.Uint32(pt[20:24]) != v.tx {
			t.Fatalf("vec[%d]: arg2/tx mismatch in decrypted plaintext", i)
		}

		// 3. Reconstruct full 212B blob from scratch and assert 212/212 byte 0-diff!
		rnd := extractPlaintextRandom(pt)
		gotBlob, err := generateKBSyncDeterministic(hw, v.dsid, v.arg2, v.tx, nonce, rnd)
		if err != nil {
			t.Fatalf("vec[%d]: generateKBSyncDeterministic: %v", i, err)
		}
		if !bytes.Equal(gotBlob, wantBlob) {
			t.Fatalf("vec[%d]: 212B blob mismatch\ngot:  %x\nwant: %x", i, gotBlob, wantBlob)
		}
		if !verifyKBSyncMAC(gotMAC, gotBlob) {
			t.Fatalf("vec[%d]: verifyKBSyncMAC failed", i)
		}

		// 4. Negative tamper checks across header, nonce, ciphertext, and MAC.
		for _, pos := range []int{0, 4, 15, 16, 191, 192, 211} {
			bad := append([]byte(nil), gotBlob...)
			bad[pos] ^= 0x01
			if verifyKBSyncMAC(gotMAC, bad) {
				t.Fatalf("vec[%d]: tamper at byte %d was not rejected", i, pos)
			}
		}
	}
}

func TestGenerateKBSyncDefaultAndTxTypes(t *testing.T) {
	hw := []byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x55}
	dsid := uint64(1234567890)

	checkBlob := func(t *testing.T, blob []byte, wantTx uint32) {
		t.Helper()
		if len(blob) != KBSyncBlobLen {
			t.Fatalf("blob len = %d, want %d", len(blob), KBSyncBlobLen)
		}
		if hdr := binary.BigEndian.Uint32(blob[0:4]); hdr != KBSyncHeaderMagic {
			t.Fatalf("header = 0x%08x, want 0x%08x", hdr, KBSyncHeaderMagic)
		}
		var nonce [kbsyncNonceLen]byte
		copy(nonce[:], blob[4:16])
		kAES, kMAC, err := deriveKBSyncKeys(hw, dsid, nonce)
		if err != nil {
			t.Fatalf("deriveKBSyncKeys: %v", err)
		}
		if !verifyKBSyncMAC(kMAC, blob) {
			t.Fatal("MAC verification failed on generated blob")
		}
		var ct [kbsyncBodyLen]byte
		copy(ct[:], blob[16:192])
		pt, err := decryptKBSyncCBC176(kAES, ct)
		if err != nil {
			t.Fatalf("decryptKBSyncCBC176: %v", err)
		}
		if got := binary.BigEndian.Uint32(pt[0:4]); got != 156 {
			t.Fatalf("inner len = %d, want 156", got)
		}
		if !bytes.Equal(pt[4:8], []byte{0x06, 0x08, 0x01, 0x00}) {
			t.Fatalf("inner version = %x, want 06080100", pt[4:8])
		}
		if got := binary.BigEndian.Uint32(pt[8:12]); got != 0 {
			t.Fatalf("arg2 = %d, want 0", got)
		}
		if got := binary.BigEndian.Uint32(pt[20:24]); got != wantTx {
			t.Fatalf("txType = %d, want %d", got, wantTx)
		}
		if pt[50]&0x80 != 0 {
			t.Fatalf("SessionID31 MSB set: 0x%02x", pt[50])
		}
		for i, b := range pt[54:102] {
			if b == 0 {
				t.Fatalf("Salt48NZ[%d] is zero", i)
			}
		}
		for i, b := range pt[144:160] {
			if b == 0 {
				t.Fatalf("Ephemeral16[%d] is zero", i)
			}
		}
		var zero16 [16]byte
		if !bytes.Equal(pt[160:176], zero16[:]) {
			t.Fatalf("padding = %x, want 16 zero bytes", pt[160:176])
		}
	}

	b1, err := GenerateKBSync(hw, dsid)
	if err != nil {
		t.Fatalf("GenerateKBSync: %v", err)
	}
	checkBlob(t, b1, KBSyncDefaultTxType)

	b2, err := GenerateKBSync(hw, dsid)
	if err != nil {
		t.Fatalf("GenerateKBSync second call: %v", err)
	}
	checkBlob(t, b2, KBSyncDefaultTxType)
	if bytes.Equal(b1, b2) {
		t.Fatal("two random GenerateKBSync calls produced identical blobs")
	}

	for _, tx := range []uint32{0, 1} {
		b, err := GenerateKBSyncWithTx(hw, dsid, tx, nil)
		if err != nil {
			t.Fatalf("GenerateKBSyncWithTx(tx=%d): %v", tx, err)
		}
		checkBlob(t, b, tx)
	}
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("entropy failure") }

func TestGenerateKBSyncValidationAndConcurrency(t *testing.T) {
	if _, err := GenerateKBSync(nil, 123); err == nil {
		t.Fatal("expected error for empty hw")
	}
	if _, err := GenerateKBSync(make([]byte, 21), 123); err == nil {
		t.Fatal("expected error for 21-byte hw")
	}
	if _, err := GenerateKBSync([]byte{1, 2, 3, 4, 5, 6}, 0); err == nil {
		t.Fatal("expected error for zero dsid")
	}
	if _, err := GenerateKBSyncWithTx([]byte{1, 2, 3, 4, 5, 6}, 42, 1, failingReader{}); err == nil {
		t.Fatal("expected error when rng fails")
	}

	// Verify non-zero rejection sampling skips zero bytes cleanly.
	stream := append(make([]byte, 12+32), bytes.Repeat([]byte{0x00, 0x7f}, 16+48)...)
	b, err := GenerateKBSyncWithTx([]byte{1, 2, 3, 4, 5, 6}, 42, 1, bytes.NewReader(stream))
	if err != nil {
		t.Fatalf("GenerateKBSyncWithTx with interspersed zeros: %v", err)
	}
	if len(b) != KBSyncBlobLen {
		t.Fatalf("len = %d, want %d", len(b), KBSyncBlobLen)
	}

	// Race-safety across concurrent goroutines.
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id uint64) {
			defer wg.Done()
			hw := []byte{0x02, 0x00, 0x00, 0x00, 0x00, byte(id + 1)}
			for iter := 0; iter < 5; iter++ {
				out, err := GenerateKBSync(hw, 1000+id)
				if err != nil || len(out) != KBSyncBlobLen {
					t.Errorf("concurrent GenerateKBSync failed: len=%d err=%v", len(out), err)
				}
			}
		}(uint64(g))
	}
	wg.Wait()
}
