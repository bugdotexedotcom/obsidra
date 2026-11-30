package recon

import (
	"net/http"
	"net/url"
)

const defaultCommonCrawlBaseURL = "https://index.commoncrawl.org/CC-MAIN-2025-30-index"

func newCommonCrawlSource(client *http.Client, base *url.URL) Source {
	return &cdxSource{
		name: "commoncrawl", client: client, base: base,
		fields: "timestamp,url,mime,mime-detected,status,digest,length,offset,filename",
	}
}
