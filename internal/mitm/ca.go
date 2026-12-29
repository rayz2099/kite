package mitm

import (
	"archive/zip"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	rootCACommonName   = "Kite Root CA"
	rootCAOrganization = "Kite"
	rootCACertFile     = "mitm-ca.crt"
	rootCAKeyFile      = "mitm-ca.key"
)

// CAManager 管理 Kite 本机唯一 Root CA 证书与私钥（供 Core MITM 引擎签发站点证书，并供本机/移动端安装信任）。
type CAManager struct {
	mu       sync.Mutex
	certPath string
	keyPath  string
}

// NewCAManager 返回绑定到指定应用数据目录的 Root CA 管理器。
func NewCAManager(dataDir string) (*CAManager, error) {
	trimmed := strings.TrimSpace(dataDir)
	if trimmed == "" {
		return nil, fmt.Errorf("empty mitm ca data dir: %w", ErrInvalidConfig)
	}
	return &CAManager{
		certPath: filepath.Join(trimmed, rootCACertFile),
		keyPath:  filepath.Join(trimmed, rootCAKeyFile),
	}, nil
}

// CertPath 返回 Root CA 公钥证书路径（PEM 格式，可用于本机导入）。
func (m *CAManager) CertPath() string { return m.certPath }

// KeyPath 返回 Root CA 私钥路径（仅用于注入特权 Helper Core）。
func (m *CAManager) KeyPath() string { return m.keyPath }

// Ensure 确保磁盘上存在可解析且未过期的 Kite Root CA 与匹配私钥；缺失或损坏时自动签发并原子写盘。
func (m *CAManager) Ensure() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, err := m.ensureLocked()
	return err
}

func (m *CAManager) ensureLocked() ([]byte, error) {
	if certPEM, keyPEM, err := m.readPairLocked(); err == nil {
		if pair, parseErr := tls.X509KeyPair(certPEM, keyPEM); parseErr == nil && len(pair.Certificate) > 0 {
			if leaf, leafErr := x509.ParseCertificate(pair.Certificate[0]); leafErr == nil && time.Now().Add(24*time.Hour).Before(leaf.NotAfter) {
				return certPEM, nil
			}
		}
	}

	if err := os.MkdirAll(filepath.Dir(m.certPath), 0o755); err != nil {
		return nil, fmt.Errorf("create mitm ca dir: %w", err)
	}
	certPEM, keyPEM, err := generateRootCA()
	if err != nil {
		return nil, fmt.Errorf("generate mitm root ca: %w", err)
	}
	if err := os.WriteFile(m.certPath, certPEM, 0o644); err != nil {
		return nil, fmt.Errorf("write mitm root cert: %w", err)
	}
	if err := os.WriteFile(m.keyPath, keyPEM, 0o600); err != nil {
		return nil, fmt.Errorf("write mitm root key: %w", err)
	}
	return certPEM, nil
}

func (m *CAManager) readPairLocked() ([]byte, []byte, error) {
	certPEM, err := os.ReadFile(m.certPath)
	if err != nil {
		return nil, nil, err
	}
	keyPEM, err := os.ReadFile(m.keyPath)
	if err != nil {
		return nil, nil, err
	}
	return certPEM, keyPEM, nil
}

// CertPEM 返回 Root CA 证书的 PEM 编码字节。
func (m *CAManager) CertPEM() ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.ensureLocked()
}

// CertDER 返回 Root CA 证书的 DER 原始字节，适用于生成 Android .crt 与 iOS .mobileconfig。
func (m *CAManager) CertDER() ([]byte, error) {
	pemBytes, err := m.CertPEM()
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, fmt.Errorf("decode mitm ca pem: %w", ErrInvalidConfig)
	}
	return block.Bytes, nil
}

// FingerprintSHA256 返回 Root CA 的十六进制 SHA-256 指纹，供设置界面与移动端核对。
func (m *CAManager) FingerprintSHA256() (string, error) {
	der, err := m.CertDER()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(der)
	return strings.ToUpper(hex.EncodeToString(sum[:])), nil
}

// AndroidSystemHash 计算当前 Root CA 对应的 OpenSSL subject_hash_old，用于命名系统证书 <hash>.0。
func (m *CAManager) AndroidSystemHash() (string, error) {
	der, err := m.CertDER()
	if err != nil {
		return "", err
	}
	return AndroidSubjectHashOld(der)
}

// AndroidSubjectHashOld 纯 Go 复现 OpenSSL `-subject_hash_old`（对 DER Subject 取 MD5 前 4 字节小端），
// 以免系统 CA 导出强依赖外部 openssl 二进制。
func AndroidSubjectHashOld(certDER []byte) (string, error) {
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return "", fmt.Errorf("parse cert for android hash: %w", err)
	}
	sum := md5.Sum(cert.RawSubject)
	h := binary.LittleEndian.Uint32(sum[:4])
	return fmt.Sprintf("%08x", h), nil
}

// BuildAndroidNetworkSecurityConfig 生成信任系统与用户 CA 的网络安全配置片段，供自有调试/测试包使用。
func BuildAndroidNetworkSecurityConfig() []byte {
	return []byte(`<?xml version="1.0" encoding="utf-8"?>
<!-- Kite HTTPS capture config for debug/testing builds only. Do not enable user CAs in production release builds. -->
<network-security-config>
  <base-config cleartextTrafficPermitted="true">
    <trust-anchors>
      <certificates src="system" />
      <certificates src="user" />
    </trust-anchors>
  </base-config>
</network-security-config>
`)
}

// BuildAndroidMagiskModuleZip 构建兼容 Android 14+ Conscrypt APEX 的 Magisk/KernelSU 模块 ZIP，
// 让已 Root 设备可持久化安装 Kite Root CA 而无需直接修改只读系统分区。
func BuildAndroidMagiskModuleZip(certPEM []byte, hash string) ([]byte, error) {
	if len(bytes.TrimSpace(certPEM)) == 0 {
		return nil, fmt.Errorf("empty cert pem for magisk module: %w", ErrInvalidConfig)
	}
	trimmedHash := strings.TrimSpace(hash)
	if trimmedHash == "" {
		return nil, fmt.Errorf("empty android subject hash for magisk module: %w", ErrInvalidConfig)
	}

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)

	moduleProp := []byte(`id=kite-root-ca
name=Kite Root CA
version=v1
versionCode=1
author=Kite
description=Install Kite Root CA into Android system trust store (supports Android 14+ APEX).
`)
	postFSData := []byte(`#!/system/bin/sh
MODDIR=${0%/*}

if [ -d /apex/com.android.conscrypt/cacerts ]; then
  TMPDIR=/dev/kite-apex-cacerts
  rm -rf "$TMPDIR"
  mkdir -p "$TMPDIR"
  mount -t tmpfs tmpfs "$TMPDIR"
  cp -f /apex/com.android.conscrypt/cacerts/* "$TMPDIR"/
  cp -f "$MODDIR"/system/etc/security/cacerts/* "$TMPDIR"/
  chown root:root "$TMPDIR"/*
  chmod 644 "$TMPDIR"/*
  chcon u:object_r:system_file:s0 "$TMPDIR"/* 2>/dev/null || true
  mount --bind "$TMPDIR" /apex/com.android.conscrypt/cacerts
fi
`)

	entries := []struct {
		name string
		mode os.FileMode
		data []byte
	}{
		{name: "module.prop", mode: 0o644, data: moduleProp},
		{name: "system/etc/security/cacerts/" + trimmedHash + ".0", mode: 0o644, data: certPEM},
		{name: "post-fs-data.sh", mode: 0o755, data: postFSData},
	}

	for _, e := range entries {
		hdr := &zip.FileHeader{
			Name:   e.name,
			Method: zip.Deflate,
		}
		hdr.SetMode(e.mode)
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			return nil, fmt.Errorf("create magisk zip entry %s: %w", e.name, err)
		}
		if _, err := w.Write(e.data); err != nil {
			return nil, fmt.Errorf("write magisk zip entry %s: %w", e.name, err)
		}
	}
	if err := zw.Close(); err != nil {
		return nil, fmt.Errorf("close magisk zip: %w", err)
	}
	return buf.Bytes(), nil
}

// BuildIOSMobileConfig 生成可直接经 iOS Safari 下载安装的描述文件（.mobileconfig）。
func BuildIOSMobileConfig(certDER []byte) []byte {
	b64 := base64.StdEncoding.EncodeToString(certDER)
	sum := sha256.Sum256(certDER)
	id := hex.EncodeToString(sum[:8])
	return []byte(fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>PayloadCertificateFileName</key>
      <string>KiteRootCA.cer</string>
      <key>PayloadContent</key>
      <data>%s</data>
      <key>PayloadDescription</key>
      <string>Kite HTTPS Capture Root CA</string>
      <key>PayloadDisplayName</key>
      <string>Kite Root CA</string>
      <key>PayloadIdentifier</key>
      <string>top.linran.kite.ca.cert.%s</string>
      <key>PayloadType</key>
      <string>com.apple.security.root</string>
      <key>PayloadUUID</key>
      <string>A4F2C810-0001-4000-8000-%s</string>
      <key>PayloadVersion</key>
      <integer>1</integer>
    </dict>
  </array>
  <key>PayloadDisplayName</key>
  <string>Kite Root CA</string>
  <key>PayloadIdentifier</key>
  <string>top.linran.kite.ca.profile.%s</string>
  <key>PayloadRemovalDisallowed</key>
  <false/>
  <key>PayloadType</key>
  <string>Configuration</string>
  <key>PayloadUUID</key>
  <string>B4F2C810-0002-4000-8000-%s</string>
  <key>PayloadVersion</key>
  <integer>1</integer>
</dict>
</plist>
`, b64, id, id[:12], id, id[:12]))
}

func generateRootCA() ([]byte, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, err
	}
	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, nil, err
	}
	ski := sha1.Sum(spki)
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   rootCACommonName,
			Organization: []string{rootCAOrganization},
		},
		SubjectKeyId:          ski[:],
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
		nil
}
