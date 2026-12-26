package store

import "errors"

type StickerPack struct {
	ID, Key, Manifest []byte
	Installed         bool
}

// SaveStickerPack accepts a manifest after authenticated download or just
// the key and installation status from another linked device.
func (s *Store) SaveStickerPack(p StickerPack) error {
	if len(p.ID) != 16 || len(p.Key) != 32 {
		return errors.New("invalid sticker pack")
	}
	_, err := s.db.Exec(`INSERT INTO sticker_pack(id,pack_key,manifest,installed)
 VALUES (?,?,?,?) ON CONFLICT(id) DO UPDATE SET installed=excluded.installed,
 manifest=CASE WHEN pack_key=excluded.pack_key THEN coalesce(excluded.manifest,manifest) ELSE excluded.manifest END,
 pack_key=excluded.pack_key`, p.ID, p.Key, p.Manifest, p.Installed)
	return err
}

func (s *Store) StickerPacks(id []byte) ([]StickerPack, error) {
	rows, err := s.db.Query("SELECT id,pack_key,manifest,installed FROM sticker_pack WHERE ? IS NULL OR id=? ORDER BY id", id, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var packs []StickerPack
	for rows.Next() {
		var p StickerPack
		if err := rows.Scan(&p.ID, &p.Key, &p.Manifest, &p.Installed); err != nil {
			return nil, err
		}
		packs = append(packs, p)
	}
	return packs, rows.Err()
}
