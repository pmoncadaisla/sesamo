package dto

// OwnKey states that data_encrypted was produced with the vault's own key. For
// a personal vault that has one, writes without it are refused: they come from
// a client that still believes the master-derived key applies, and what it
// wrote would be unreadable.
type CreateItemRequest struct {
	DataEncrypted string `json:"data_encrypted" binding:"required"`
	OwnKey        bool   `json:"own_key"`
}

type UpdateItemRequest struct {
	DataEncrypted string `json:"data_encrypted" binding:"required"`
	Version       int    `json:"version" binding:"required"`
	OwnKey        bool   `json:"own_key"`
}
