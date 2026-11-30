package recon

import (
	"net/http"
	"net/url"
)

const defaultWaybackBaseURL = "https://web.archive.org/cdx/search/cdx"

func newWaybackSource(client *http.Client, base *url.URL) Source {
	return &cdxSource{
		name: "wayback", client: client, base: base,
		fields: "timestamp,original,mimetype,statuscode,digest",
	}
}
