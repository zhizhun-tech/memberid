// Package pagefooter shares the installation footer across interactive HTML pages.
package pagefooter

import (
	_ "embed"
	"html/template"
	"io/fs"
)

//go:embed brand.css
var brand string

//go:embed footer.html
var footer string

func Parse(files fs.FS, name string) *template.Template {
	page := template.Must(template.New(name).Parse(footer))
	template.Must(page.New("brand.css").Parse(brand))
	return template.Must(page.ParseFS(files, name))
}
