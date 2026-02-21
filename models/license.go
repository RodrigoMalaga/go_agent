package models

type License struct {
	Header    LicenseHeader  `json:"header"`
	Payload   LicensePayload `json:"payload"`
	Signature string         `json:"signature"`
}

type LicenseHeader struct {
	Algoritmo string `json:"algoritmo"` // ed25519
	Version   string `json:"version"`   // 1.0.1
	Issuer    string `json:"issuer"`    // LMS-HORUS
	IssuedAt  string `json:"issued_at"` // RFC3339 UTC o ZULU
	KeyID     string `json:"kid"`       // identificador de clave LMS
}

type LicensePayload struct {
	LicenseID string `json:"license_id"`
	DeviceID  string `json:"device_id"`

	Product struct {
		Type string `json:"type"` // software | embedded | thirdparty
		Code string `json:"code"` // LPR-HORUS, SPARK1, etc
	} `json:"product"`

	Fingerprint struct {
		Serial    string `json:"serial"`
		RAMMB     int    `json:"ram_mb"`
		StorageGB int    `json:"storage_gb"`
	} `json:"fingerprint"`

	Features map[string]bool `json:"features,omitempty"`

	NotBefore string `json:"not_before"` // RFC3339 UTC o ZULU
	ExpiresAt string `json:"expires_at"` // RFC3339 UTC o ZULU
}

type ActivationRequest struct {
	DeviceID    string `json:"device_id"`
	ProductType string `json:"product_type"`
}

type ActivationRequestResponse struct {
	DeviceID    string `json:"device_id"`
	ChallengeID string `json:"challenge_id"`
	Challenge   string `json:"challenge"`
	ExpiresAt   string `json:"expires_at"`
}

type ActivationConfirm struct {
	DeviceID          string `json:"device_id"`
	ChallengeID       string `json:"challenge_id"`
	ChallengeResponse string `json:"challenge_response"`
}

type ActivationConfirmResponse struct {
	Status       string   `json:"status"`
	LicenseData  *License `json:"license_data,omitempty"`
	LMSPublicKey string   `json:"lms_public_key"`
	ExpiresAt    string   `json:"expires_at,omitempty"`
}
