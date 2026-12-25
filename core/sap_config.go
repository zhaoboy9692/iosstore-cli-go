package core

// SapConfig 由 store/auth 从 Apple URL bag 解析，供 sap 签名器使用。
type SapConfig struct {
	AuthEndpoint   *URL
	AMDFinishURL   *URL
	AMDSyncURL     *URL
	SetupURL       *URL
	CertificateURL *URL
	Version        uint32
}
