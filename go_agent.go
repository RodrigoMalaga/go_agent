package go_agent

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/RodrigoMalaga/go_agent/models"
	"github.com/RodrigoMalaga/go_agent/state"
	"github.com/RodrigoMalaga/go_agent/utilidades"
)

func ValidateLicense() error {
	licensePath := "/opt/lms-agent/se/license.json"
	pubKeyPath := "/opt/lms-agent/se/lms_public.pem"

	// 1️⃣ Leer licencia
	data, err := os.ReadFile(licensePath)
	if err != nil {
		return fmt.Errorf("cannot read license file: %w", err)
	}

	var license models.License
	if err := json.Unmarshal(data, &license); err != nil {
		return fmt.Errorf("invalid license json: %w", err)
	}

	// 2️⃣ Reconstruir objeto firmado (header + payload)
	unsigned := struct {
		Header  models.LicenseHeader  `json:"header"`
		Payload models.LicensePayload `json:"payload"`
	}{
		Header:  license.Header,
		Payload: license.Payload,
	}

	unsignedBytes, err := json.Marshal(unsigned)
	if err != nil {
		return fmt.Errorf("cannot re-marshal license: %w", err)
	}

	// 3️⃣ Verificar firma
	sigBytes, err := base64.StdEncoding.DecodeString(license.Signature)
	if err != nil {
		return fmt.Errorf("invalid base64 signature: %w", err)
	}

	// 4️⃣ Cargar clave pública de LMS
	pubKeyData, err := os.ReadFile(pubKeyPath)
	if err != nil {
		return fmt.Errorf("cannot read LMS public key: %w", err)
	}
	var pubKeyBytes []byte

	block, _ := pem.Decode(pubKeyData)
	if block != nil {
		pubKeyBytes = block.Bytes
	} else {
		clean := strings.TrimSpace(string(pubKeyData))
		pubKeyBytes, err = base64.StdEncoding.DecodeString(clean)
		if err != nil {
			return fmt.Errorf("invalid base64 public key: %w", err)
		}
	}
	lmsPublicKey := ed25519.PublicKey(pubKeyBytes)

	// 5️⃣ Verificar firma con clave pública
	if !ed25519.Verify(lmsPublicKey, unsignedBytes, sigBytes) {
		return fmt.Errorf("license signature verification failed")
	}

	// 4️⃣ Validar fechas
	now := time.Now().UTC()

	notBefore, err := time.Parse(time.RFC3339, license.Payload.NotBefore)
	if err != nil {
		return fmt.Errorf("invalid not_before format: %w", err)
	}

	expiresAt, err := time.Parse(time.RFC3339, license.Payload.ExpiresAt)
	if err != nil {
		return fmt.Errorf("invalid expires_at format: %w", err)
	}

	if now.Before(notBefore) {
		return fmt.Errorf("license not yet valid: %s < %s", now, notBefore)
	}

	if now.After(expiresAt) {
		return fmt.Errorf("license expired: %s > %s", now, expiresAt)
	}

	// 5️⃣ Validar DeviceID
	provisionState, err := state.Load()
	if err != nil || provisionState == nil {
		return fmt.Errorf("cannot load provision state: %w", err)
	}
	if license.Payload.DeviceID != provisionState.DeviceID {
		return fmt.Errorf("license DeviceID does not match provisioned device")
	}

	// 6️⃣ Validar fingerprint contra hardware real
	rootKey := []byte("H0rUs-SUP3R-S3CR3T-KEY")

	currentFP, err := utilidades.BuildFingerprint(rootKey, 735, provisionState.ProvisionedAt)
	if err != nil {
		return fmt.Errorf("cannot build current fingerprint: %w", err)
	}

	if license.Payload.DeviceID != currentFP.DeviceID {
		return fmt.Errorf("license DeviceID does not match current device fingerprint")
	}

	// 7️⃣ Validamos el serial de la rpi
	if license.Payload.Fingerprint.Serial != currentFP.CPUSerial {
		return fmt.Errorf("license serial does not match current device serial")
	}

	return nil
}
