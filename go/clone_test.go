package sandbox

import (
	"reflect"
	"testing"
	"time"
)

// TestClonesShareNothingWithTheirSource fills every exported field of each cloned type, at any depth, and fails when
// the clone shares a map, a slice or a pointer with its source: a field added to one of these types must be copied by
// its clone method, or a caller's change to a copy reaches the handle.
func TestClonesShareNothingWithTheirSource(t *testing.T) {
	t.Run("SandboxInfo", func(t *testing.T) {
		var source SandboxInfo
		fill(reflect.ValueOf(&source).Elem())
		requireNothingShared(t, "SandboxInfo", reflect.ValueOf(source), reflect.ValueOf(source.clone()))
	})
	t.Run("SecretInfo", func(t *testing.T) {
		var source SecretInfo
		fill(reflect.ValueOf(&source).Elem())
		requireNothingShared(t, "SecretInfo", reflect.ValueOf(source), reflect.ValueOf(source.clone()))
	})
	t.Run("FeaturesAction", func(t *testing.T) {
		var source FeaturesAction
		fill(reflect.ValueOf(&source).Elem())
		requireNothingShared(t, "FeaturesAction", reflect.ValueOf(source), reflect.ValueOf(source.clone()))
	})
}

var timeType = reflect.TypeFor[time.Time]()

// fill gives every exported field a non-zero value: one element in each slice and map, an allocated target for each
// pointer.
func fill(v reflect.Value) {
	switch v.Kind() {
	case reflect.String:
		v.SetString("x")
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		v.SetInt(1)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		v.SetUint(1)
	case reflect.Float32, reflect.Float64:
		v.SetFloat(1)
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
		fill(v.Elem())
	case reflect.Slice:
		v.Set(reflect.MakeSlice(v.Type(), 1, 1))
		fill(v.Index(0))
	case reflect.Map:
		v.Set(reflect.MakeMap(v.Type()))
		key, elem := reflect.New(v.Type().Key()).Elem(), reflect.New(v.Type().Elem()).Elem()
		fill(key)
		fill(elem)
		v.SetMapIndex(key, elem)
	case reflect.Struct:
		if v.Type() == timeType {
			v.Set(reflect.ValueOf(time.Unix(1, 0)))
			return
		}
		for i := range v.NumField() {
			if v.Type().Field(i).IsExported() {
				fill(v.Field(i))
			}
		}
	}
}

// requireNothingShared walks a source and its clone together and fails on each map, slice or pointer they share.
func requireNothingShared(t *testing.T, path string, source, clone reflect.Value) {
	t.Helper()
	switch source.Kind() {
	case reflect.Pointer, reflect.Slice, reflect.Map:
		if source.IsNil() {
			return
		}
		if source.UnsafePointer() == clone.UnsafePointer() {
			t.Errorf("%s is shared between the source and its clone; copy it in the clone method", path)
			return
		}
	}
	switch source.Kind() {
	case reflect.Pointer:
		requireNothingShared(t, path, source.Elem(), clone.Elem())
	case reflect.Slice:
		for i := range min(source.Len(), clone.Len()) {
			requireNothingShared(t, path+"[]", source.Index(i), clone.Index(i))
		}
	case reflect.Map:
		for _, key := range source.MapKeys() {
			if elem := clone.MapIndex(key); elem.IsValid() {
				requireNothingShared(t, path+"[key]", source.MapIndex(key), elem)
			}
		}
	case reflect.Struct:
		if source.Type() == timeType {
			return
		}
		for i := range source.NumField() {
			if field := source.Type().Field(i); field.IsExported() {
				requireNothingShared(t, path+"."+field.Name, source.Field(i), clone.Field(i))
			}
		}
	}
}
