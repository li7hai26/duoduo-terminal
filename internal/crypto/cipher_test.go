package crypto

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCipherEncryptDecrypt(t *testing.T) {
	c := NewCipher("super-secret-master-key")

	plaintexts := []string{
		"password123!",
		"-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAA=\n-----END OPENSSH PRIVATE KEY-----",
		"你好世界🔐",
		"a",
	}

	for _, pt := range plaintexts {
		enc, err := c.Encrypt(pt)
		require.NoError(t, err)
		assert.NotEqual(t, pt, enc)

		dec, err := c.Decrypt(enc)
		require.NoError(t, err)
		assert.Equal(t, pt, dec)
	}
}

func TestCipherEmptyString(t *testing.T) {
	c := NewCipher("secret")

	enc, err := c.Encrypt("")
	require.NoError(t, err)
	assert.Equal(t, "", enc)

	dec, err := c.Decrypt("")
	require.NoError(t, err)
	assert.Equal(t, "", dec)
}

func TestCipherRandomNonce(t *testing.T) {
	c := NewCipher("secret")

	enc1, err := c.Encrypt("same-plaintext")
	require.NoError(t, err)
	enc2, err := c.Encrypt("same-plaintext")
	require.NoError(t, err)
	assert.NotEqual(t, enc1, enc2, "two encryptions of same plaintext must differ due to random nonce")
}

func TestCipherWrongKeyAndTampering(t *testing.T) {
	c1 := NewCipher("key-one")
	c2 := NewCipher("key-two")

	enc, err := c1.Encrypt("sensitive-data")
	require.NoError(t, err)

	_, err = c2.Decrypt(enc)
	assert.Error(t, err)

	_, err = c1.Decrypt("not-valid-base64!!!")
	assert.Error(t, err)

	// Valid base64 but shorter than GCM nonce size (12 bytes)
	_, err = c1.Decrypt("YWJj")
	assert.Error(t, err)
}
