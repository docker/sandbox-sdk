package sandbox

import (
	"context"
	"iter"
)

// Page is one page of a list: its items, the cursor of the next page (empty on the last) and the total number of items matching the filter.
type Page[T any] struct {
	Items          []T
	NextPageCursor string
	TotalCount     int64
}

func pages[T any](ctx context.Context, fetch func(ctx context.Context, pageCursor string) (Page[T], error)) iter.Seq2[T, error] {
	return func(yield func(T, error) bool) {
		pageCursor := ""
		for {
			page, err := fetch(ctx, pageCursor)
			if err != nil {
				var zero T
				yield(zero, err)
				return
			}
			for _, item := range page.Items {
				if !yield(item, nil) {
					return
				}
			}
			if page.NextPageCursor == "" {
				return
			}
			pageCursor = page.NextPageCursor
		}
	}
}
