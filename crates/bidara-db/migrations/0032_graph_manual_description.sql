-- Description manual per graph (mis. nama peer BGP): tampil kecil
-- di bawah judul, menang atas port_description hasil discovery,
-- tidak ditimpa refresh metadata/rediscovery.
ALTER TABLE graphs ADD COLUMN IF NOT EXISTS manual_description TEXT;
