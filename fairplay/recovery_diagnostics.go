package fairplay

import (
	"errors"
	"strconv"

	"iosstore/core"
)

// RecoveryPhase identifies the stage of current-format recovery a problem belongs to.
type RecoveryPhase int

const (
	RecoveryPhaseInputs RecoveryPhase = iota
	RecoveryPhaseDatabase
	RecoveryPhaseSelection
	RecoveryPhaseLicense
	RecoveryPhaseSample
)

// recoveryChecks are the fixed diagnostic identifiers; existing identifiers must remain stable.
var recoveryChecks = [...]string{
	"SIDB body exceeds the supported bound",
	"SIDB children do not fill their parent",
	"account-class derivation requires six hardware bytes",
	"ambiguous tag constructor codebook",
	"capture contains an unsafe relative path",
	"capture contains distinct SIDB databases; selection is ambiguous",
	"capture contains duplicate descriptors",
	"capture contains no SIDB database",
	"capture descriptor has an invalid size",
	"capture directories and files must be private",
	"capture exceeds its total size limit",
	"capture executable or selector metadata is inconsistent",
	"capture hardware descriptor is inconsistent",
	"capture input does not match its descriptor",
	"capture input exceeds its size limit",
	"capture input grew beyond its size limit",
	"capture input grew while reading",
	"capture is missing a required role descriptor",
	"capture keyfile suffix disagrees with its variant",
	"capture path has an invalid file type",
	"capture role input exceeds its size limit",
	"capture sample IPA descriptor is inconsistent",
	"capture size overflow",
	"current SIDB codec did not reach its bounded exit",
	"current SIDB container authentication failed",
	"current SIDB has unmapped source or payload geometry",
	"current capture recovery requires Unix private-file permissions",
	"current outer digest exceeded its iteration bound",
	"current outer digest has an unmapped control state",
	"current recovery requires a six-byte hardware identity",
	"duplicate selected SIDB route tag",
	"empty captured legacy SUPF requires a signed v5 companion",
	"excessive SIDB child count",
	"excessive SIDB trailing padding",
	"installed SINF does not match the current capture selector",
	"installed SINF exceeds the supported bound",
	"installed SINF must belong to the captured app",
	"invalid SIDB node extent",
	"invalid SIDB version leaf",
	"invalid capture path component",
	"invalid current SIDB authentication geometry",
	"invalid current SIDB payload size",
	"invalid current SIDB selected state slot",
	"invalid current outer pre-round",
	"invalid current outer state geometry",
	"invalid or excessive SIDB tree geometry",
	"missing hardware snapshot",
	"missing installed SINF snapshot",
	"negative capture file size",
	"recovery output already exists",
	"recovery output needs a parent",
	"recovery requires a matching sample IPA",
	"recovery requires a signed SUPF or SUPP keyfile for the installed executable",
	"sample SINF selector does not match the capture",
	"selected SIDB value did not authenticate the SINF",
	"tag constructor requires a six-byte hardware identity",
	"unknown SIDB tag constructor code",
	"unsupported SIDB account schema",
	"unsupported SIDB format",
	"unsupported SIDB root tag",
	"unsupported SIDB schema version",
	"unsupported SIDB selected value leaf",
	"unsupported SIDB sign leaf",
	"unsupported SIDB type leaf",
	"unsupported capture schema or file count",
	"unsupported current SIDB version or input geometry",
	"unsupported optional outer input",
	"unsupported selected SIDB route",
	"FairPlay certificate authority signature failed",
	"FairPlay keyfile has an invalid size",
	"FairPlay keyfile variant disagrees with its file class",
	"FairPlay signed keyfile prefix authentication failed",
	"SUPF certificate has invalid bounds",
	"SUPF signature has invalid bounds",
	"SUPP certificate and signature have invalid bounds",
	"SUPP page records have invalid bounds",
	"invalid BMP distinguished name",
	"invalid FairPlay certificate or signature extent",
	"invalid RSA public key bit string",
	"invalid authority signature bit string",
	"invalid authority signature length",
	"missing selected SIDB route tag",
	"parse FairPlay certificate",
	"truncated keyfile length",
	"unexpected FairPlay certificate authority",
	"unexpected FairPlay certificate subject",
	"unsupported FairPlay RSA key geometry",
	"unsupported FairPlay authority signature algorithm",
	"unsupported FairPlay distinguished-name string",
	"unsupported FairPlay keyfile envelope variant",
	"unsupported FairPlay public key algorithm",
}

// RecoveryChecks returns a copy of the fixed check identifiers in diagnostic order.
func RecoveryChecks() []string {
	return append([]string(nil), recoveryChecks[:]...)
}

// RecoveryProblem describes a current-recovery diagnostic attached to an error.
type RecoveryProblem struct {
	Phase RecoveryPhase
	Check *int
}

func recoveryPhaseName(phase RecoveryPhase) string {
	switch phase {
	case RecoveryPhaseInputs:
		return "inputs"
	case RecoveryPhaseDatabase:
		return "database"
	case RecoveryPhaseSelection:
		return "selection"
	case RecoveryPhaseLicense:
		return "license"
	case RecoveryPhaseSample:
		return "sample"
	}
	return ""
}

// AnnotateRecoveryProblem adds the "Model preparation checks failed" layer and
// records the phase/check as error fields.
func AnnotateRecoveryProblem(err error, phase RecoveryPhase) error {
	e := core.ToError(err)
	if e == nil {
		return nil
	}
	var check *int
	for _, cause := range e.Chain() {
		for index, name := range recoveryChecks {
			if cause == name {
				value := index
				check = &value
				break
			}
		}
		if check != nil {
			break
		}
	}
	e.Context("Model preparation checks failed")
	e.Set("recovery_phase", recoveryPhaseName(phase))
	checkText := ""
	if check != nil {
		checkText = strconv.Itoa(*check)
	}
	e.Set("recovery_check", checkText)
	return e
}

// RecoveryProblemFrom extracts a RecoveryProblem attached by AnnotateRecoveryProblem.
func RecoveryProblemFrom(err error) (RecoveryProblem, bool) {
	var e *core.Error
	if !errors.As(err, &e) {
		return RecoveryProblem{}, false
	}
	phase := e.Field("recovery_phase")
	if phase == "" {
		return RecoveryProblem{}, false
	}
	problem := RecoveryProblem{Phase: RecoveryPhaseInputs}
	for _, candidate := range []RecoveryPhase{
		RecoveryPhaseInputs, RecoveryPhaseDatabase, RecoveryPhaseSelection,
		RecoveryPhaseLicense, RecoveryPhaseSample,
	} {
		if phase == recoveryPhaseName(candidate) {
			problem.Phase = candidate
		}
	}
	check := e.Field("recovery_check")
	if check != "" {
		if value, parseErr := strconv.ParseUint(check, 10, 64); parseErr == nil {
			index := int(value)
			problem.Check = &index
		}
	}
	return problem, true
}

// Message returns the fixed user-facing text with its diagnostic code.
func (p RecoveryProblem) Message() string {
	var text string
	switch p.Phase {
	case RecoveryPhaseInputs:
		text = "The collected files did not pass the integrity and signature checks."
	case RecoveryPhaseDatabase:
		text = "This Mac's local authorization data could not be read or authenticated by the current recovery method."
	case RecoveryPhaseSelection:
		text = "The selected app's authorization could not be located in this Mac's supported authorization records."
	case RecoveryPhaseLicense:
		text = "The recovered authorization did not validate the selected app's license."
	case RecoveryPhaseSample:
		text = "The recovered model did not pass decryption of the matching sample IPA."
	}
	code := "unclassified"
	if p.Check != nil {
		code = leftPadZero(*p.Check+1, 3)
	}
	return text + " No model was saved. Diagnostic: FP-R-" + code + "."
}

func leftPadZero(value, width int) string {
	text := strconv.Itoa(value)
	for len(text) < width {
		text = "0" + text
	}
	return text
}
