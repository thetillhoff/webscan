package httpProtocolScan

type Result struct {
	isAvailableViaHttp   bool
	httpStatusCode       int
	httpRedirectLocation string
	httpBodySize         int
	httpRedirectChain    []Hop
	httpVersions         []string

	isAvailableViaHttps   bool
	httpsStatusCode       int
	httpsRedirectLocation string
	httpsBodySize         int
	httpsRedirectChain    []Hop
	httpsVersions         []string

	recommendations []string
}

func (result Result) IsAvailableViaHttp() bool {
	return result.isAvailableViaHttp
}

func (result Result) IsAvailableViaHttps() bool {
	return result.isAvailableViaHttps
}

func (result Result) HttpRedirectLocation() string {
	return result.httpRedirectLocation
}

func (result Result) HttpsRedirectLocation() string {
	return result.httpsRedirectLocation
}

func (result Result) HttpStatusCode() int {
	return result.httpStatusCode
}

func (result Result) HttpsStatusCode() int {
	return result.httpsStatusCode
}

// HttpRedirects reports whether the HTTP side answers with a redirect.
func (result Result) HttpRedirects() bool {
	return result.httpRedirectLocation != ""
}

// HttpsRedirects reports whether the HTTPS side answers with a redirect.
func (result Result) HttpsRedirects() bool {
	return result.httpsRedirectLocation != ""
}
