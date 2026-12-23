package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/task"

	"golang.org/x/mod/semver"
)

type Release struct {
	Tag        string  `json:"tag_name"`
	Draft      bool    `json:"draft"`
	Prerelease bool    `json:"prerelease"`
	URL        string  `json:"html_url"`
	Body       string  `json:"body"`
	Assets     []Asset `json:"assets"`
}

type Asset struct {
	Name        string    `json:"name"`
	Size        int64     `json:"size"`
	Digest      string    `json:"digest"`
	UpdatedAt   time.Time `json:"updated_at"`
	DownloadURL string    `json:"browser_download_url"`
}

func (a *Asset) SHA256() string {
	return strings.TrimPrefix(a.Digest, "sha256:")
}

func (r *Release) PoolPath(asset *Asset) string {
	return "pool/" + r.Tag + "/" + asset.Name
}

func fetchReleases(ctx context.Context) (stable *Release, testing *Release, err error) {
	body, err := httpGet(ctx, "https://api.github.com/repos/"+repository+"/releases?per_page=100", os.Getenv("GITHUB_TOKEN"))
	if err != nil {
		return nil, nil, err
	}
	defer body.Close()
	var releases []*Release
	err = json.NewDecoder(body).Decode(&releases)
	if err != nil {
		return nil, nil, err
	}
	for _, release := range releases {
		switch {
		case release.Draft:
		case release.Prerelease:
			testing = latestRelease(testing, release)
		default:
			stable = latestRelease(stable, release)
		}
	}
	if stable == nil || testing == nil {
		return nil, nil, E.New("missing stable or testing release")
	}
	return stable, testing, nil
}

func latestRelease(current *Release, other *Release) *Release {
	if current == nil || semver.Compare(other.Tag, current.Tag) > 0 {
		return other
	}
	return current
}

// readAssets parses package metadata from the head of each asset, without downloading the payload.
func readAssets[T any](ctx context.Context, release *Release, match func(name string) bool, read func(reader io.Reader) (T, error)) ([]*Asset, []T, error) {
	var assets []*Asset
	for i := range release.Assets {
		if match(release.Assets[i].Name) {
			assets = append(assets, &release.Assets[i])
		}
	}
	packages := make([]T, len(assets))
	var group task.Group
	for i, asset := range assets {
		group.Append(asset.Name, func(ctx context.Context) error {
			body, err := httpGet(ctx, asset.DownloadURL, "")
			if err != nil {
				return err
			}
			defer body.Close()
			packages[i], err = read(body)
			return err
		})
	}
	group.Concurrency(8)
	group.FastFail()
	return assets, packages, group.Run(ctx)
}

func httpGet(ctx context.Context, url string, token string) (io.ReadCloser, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		return nil, err
	}
	if response.StatusCode != http.StatusOK {
		response.Body.Close()
		return nil, E.New("unexpected status: ", response.Status)
	}
	return response.Body, nil
}

func writeJSON(name string, value any) error {
	var output bytes.Buffer
	encoder := json.NewEncoder(&output)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	err := encoder.Encode(value)
	if err != nil {
		return err
	}
	return writeFile(name, output.Bytes())
}
