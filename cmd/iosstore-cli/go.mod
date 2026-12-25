module iosstore/cli

go 1.25

require (
	iosstore/core v0.0.0
	iosstore/engine v0.0.0
	iosstore/fairplay v0.0.0
)

replace (
	iosstore/adi => ../../adi
	iosstore/core => ../../core
	iosstore/engine => ../../engine
	iosstore/fairplay => ../../fairplay
	iosstore/sap => ../../sap
	iosstore/store => ../../store
)
