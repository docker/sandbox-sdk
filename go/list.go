package sandbox

import (
	"context"
	"iter"
)

// Page is one page of list results; NextPageCursor is empty on the last page.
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
