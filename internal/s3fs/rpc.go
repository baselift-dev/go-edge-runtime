package s3fs

import "context"

type Request struct {
	Op        string      `json:"op"`
	Path      string      `json:"path"`
	Dest      string      `json:"dest"`
	Handle    uint64      `json:"handle"`
	Options   OpenOptions `json:"options"`
	Recursive bool        `json:"recursive"`
	Data      []byte      `json:"data"`
	Size      int         `json:"size"`
	MaxBytes  int64       `json:"maxBytes"`
}

func (f *FS) Call(ctx context.Context, r Request) (any, error) {
	switch r.Op {
	case "open":
		return f.Open(ctx, r.Path, r.Options)
	case "readFile":
		return f.ReadFile(ctx, r.Path, r.MaxBytes)
	case "openReadFile":
		id, err := f.Open(ctx, r.Path, OpenOptions{Read: true})
		if err != nil {
			return nil, err
		}
		file, err := f.File(id)
		if err != nil {
			return nil, err
		}
		file.strictRead = true
		return struct {
			Handle uint64 `json:"handle"`
			Size   int64  `json:"size"`
		}{id, file.sizeHint}, nil
	case "close":
		return nil, f.CloseFile(r.Handle)
	case "mkdir":
		return nil, f.Mkdir(ctx, r.Path, r.Recursive)
	case "remove":
		return nil, f.Remove(ctx, r.Path, r.Recursive)
	case "copyFile":
		return nil, f.Copy(ctx, r.Path, r.Dest)
	case "stat", "lstat":
		return f.Stat(ctx, r.Path)
	case "readDir":
		return f.ReadDir(ctx, r.Path)
	case "read", "write", "sync", "fstat":
		file, err := f.File(r.Handle)
		if err != nil {
			return nil, err
		}
		switch r.Op {
		case "read":
			return file.Read(ctx, r.Size)
		case "write":
			return file.Write(ctx, r.Data)
		case "sync":
			return nil, file.Sync()
		case "fstat":
			return file.Stat(ctx)
		}
	}
	return nil, unsupported()
}
