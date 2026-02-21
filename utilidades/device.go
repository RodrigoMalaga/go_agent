package utilidades

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// Fingerprint representa los datos físicos y de la clave Horus
type Fingerprint struct {
	CPUModel  string
	CPUSerial string
	Model     string
	RAMMB     int
	StorageGB int
	HorusKey  string
	DeviceID  string
}

// DeriveHorusKey genera la clave Horus rotada según el día del provisioning
func DeriveHorusKey(rootKey []byte, provisioningDate time.Time, standardRounds int) []byte {
	day := provisioningDate.Day() // 1-31
	rounds := day * standardRounds

	key := rootKey
	for i := 0; i < rounds; i++ {
		sum := sha256.Sum256(key)
		key = sum[:]
	}

	return key
}

func GetCPUModel() string {
	data, err := os.ReadFile("/proc/device-tree/compatible")
	if err != nil {
		return "unknown"
	}
	lines := strings.Split(string(data), "\x00") // Device tree usa NULL como separador
	for _, l := range lines {
		if strings.HasPrefix(l, "brcm,") {
			return strings.TrimPrefix(l, "brcm,")
		}
	}
	return "unknown"
}

// GetCPUSerial obtiene el serial de la CPU desde /proc/cpuinfo
func GetCPUSerial() (string, string, error) {
	data, err := os.ReadFile("/proc/cpuinfo")
	if err != nil {
		return "", "", err
	}
	var serial, model string
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "Serial") {
			parts := strings.Split(line, ":")
			if len(parts) == 2 {
				serial = strings.TrimSpace(parts[1])
			}
		}
		if strings.HasPrefix(line, "Model") {
			parts := strings.Split(line, ":")
			if len(parts) == 2 {
				model = strings.TrimSpace(parts[1])
			}
		}
	}
	if serial != "" && model != "" {
		return serial, model, nil
	}
	return "", "", errors.New("serial or model not found")
}

// GetRAMMB obtiene la memoria RAM total en MB desde /proc/meminfo
func GetRAMMB() (int, error) {
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, err
	}

	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "MemTotal:") {
			fields := strings.Fields(line)
			kb, _ := strconv.Atoi(fields[1])
			return kb / 1024, nil
		}
	}
	return 0, fmt.Errorf("MemTotal not found")
}

// GetStorageGB obtiene el tamaño total de la microSD en GB usando lsblk
func GetStorageGB() (int, error) {
	out, err := exec.Command("lsblk", "-b", "-n", "-d", "-o", "SIZE", "/dev/mmcblk0").Output()
	if err != nil {
		return 0, err
	}

	sizeStr := strings.TrimSpace(string(out))
	sizeBytes, err := strconv.ParseInt(sizeStr, 10, 64)
	if err != nil {
		return 0, err
	}

	gb := int(sizeBytes / (1024 * 1024 * 1024))
	return gb, nil
}

// GenerateDeviceID genera un hash seguro SHA-256 de todos los elementos del fingerprint
func GenerateDeviceID(cpuSerial string, ramMB, storageGB int, horusKey []byte) string {
	input := fmt.Sprintf("%x|%s|%d|%d", horusKey, cpuSerial, ramMB, storageGB)
	sum := sha256.Sum256([]byte(input))
	return hex.EncodeToString(sum[:])
}

// BuildFingerprint genera la estructura Fingerprint completa lista para el provisioning
func BuildFingerprint(rootKey []byte, standardRounds int, provisioningDate time.Time) (*Fingerprint, error) {
	cpuSerial, model, err := GetCPUSerial()
	if err != nil {
		return nil, err
	}

	ram, err := GetRAMMB()
	if err != nil {
		return nil, err
	}

	storage, err := GetStorageGB()
	if err != nil {
		return nil, err
	}

	horusKey := DeriveHorusKey(rootKey, provisioningDate, standardRounds)
	deviceID := GenerateDeviceID(cpuSerial, ram, storage, horusKey)

	return &Fingerprint{
		CPUModel:  GetCPUModel(),
		CPUSerial: cpuSerial,
		Model:     model,
		RAMMB:     ram,
		StorageGB: storage,
		HorusKey:  hex.EncodeToString(horusKey),
		DeviceID:  deviceID,
	}, nil
}

// Ejemplo de uso
func Example() {
	rootKey := []byte("EstaEsLaRootKeySecretaDeHorus32bytes!!")
	standardRounds := 1000
	provisioningDate := time.Now()

	fp, err := BuildFingerprint(rootKey, standardRounds, provisioningDate)
	if err != nil {
		fmt.Println("Error:", err)
		return
	}

	fmt.Printf("CPU Serial: %s\n", fp.CPUSerial)
	fmt.Printf("RAM MB: %d\n", fp.RAMMB)
	fmt.Printf("Storage GB: %d\n", fp.StorageGB)
	fmt.Printf("Horus Key: %s\n", fp.HorusKey)
	fmt.Printf("Device ID: %s\n", fp.DeviceID)
}
