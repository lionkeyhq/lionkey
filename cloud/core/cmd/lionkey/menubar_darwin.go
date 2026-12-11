//go:build darwin

package main

import (
	"context"
	"errors"
	"runtime"
	"sync"
	"unsafe"

	"github.com/ebitengine/purego"
	"github.com/ebitengine/purego/objc"
)

// init pins the main goroutine to the OS main thread and installs the Cocoa UI factory.
func init() {
	runtime.LockOSThread()
	newStatusUI = newCocoaStatusUI
}

// Objective-C classes, resolved by loadAppKit (AppKit is loaded only by `lionkey menubar`, never by other commands).
var clsApp, clsBar, clsMenu, clsItem, clsImg, clsData, clsStr, clsPool objc.Class

// loadAppKit loads AppKit and resolves the classes the status item uses.
func loadAppKit() error {
	if _, err := purego.Dlopen("/System/Library/Frameworks/AppKit.framework/AppKit", purego.RTLD_NOW|purego.RTLD_GLOBAL); err != nil {
		return err
	}
	for _, c := range []struct {
		dst  *objc.Class
		name string
	}{{&clsApp, "NSApplication"}, {&clsBar, "NSStatusBar"}, {&clsMenu, "NSMenu"}, {&clsItem, "NSMenuItem"}, {&clsImg, "NSImage"}, {&clsData, "NSData"}, {&clsStr, "NSString"}, {&clsPool, "NSAutoreleasePool"}} {
		if *c.dst = objc.GetClass(c.name); *c.dst == 0 {
			return errors.New("menubar: AppKit class " + c.name + " not found")
		}
	}
	return nil
}

// Cached selectors.
var (
	selSharedApp   = objc.RegisterName("sharedApplication")
	selSetPolicy   = objc.RegisterName("setActivationPolicy:")
	selSysBar      = objc.RegisterName("systemStatusBar")
	selItemLen     = objc.RegisterName("statusItemWithLength:")
	selRetain      = objc.RegisterName("retain")
	selButton      = objc.RegisterName("button")
	selSetImage    = objc.RegisterName("setImage:")
	selSetTemplate = objc.RegisterName("setTemplate:")
	selAlloc       = objc.RegisterName("alloc")
	selInitData    = objc.RegisterName("initWithData:")
	selSetTitle    = objc.RegisterName("setTitle:")
	selInit        = objc.RegisterName("init")
	selAutoEn      = objc.RegisterName("setAutoenablesItems:")
	selInitTitle   = objc.RegisterName("initWithTitle:action:keyEquivalent:")
	selSetTarget   = objc.RegisterName("setTarget:")
	selSetTag      = objc.RegisterName("setTag:")
	selAddItem     = objc.RegisterName("addItem:")
	selSepItem     = objc.RegisterName("separatorItem")
	selSetEnable   = objc.RegisterName("setEnabled:")
	selTerminate   = objc.RegisterName("terminate:")
	selSetMenu     = objc.RegisterName("setMenu:")
	selRun         = objc.RegisterName("run")
	selPerfMain    = objc.RegisterName("performSelectorOnMainThread:withObject:waitUntilDone:")
	selClick       = objc.RegisterName("lkClick:")
	selTag         = objc.RegisterName("tag")
	selDataBytes   = objc.RegisterName("dataWithBytes:length:")
	selUTF8        = objc.RegisterName("stringWithUTF8String:")
	selDrain       = objc.RegisterName("drain")
)

// cocoaStatusUI is the macOS status item, driven through purego without cgo.
type cocoaStatusUI struct {
	mu         sync.Mutex
	statusItem objc.ID
	onClick    func(int)
	pending    string
}

// activeCocoaUI is the instance currently receiving menu clicks.
var activeCocoaUI *cocoaStatusUI

// lkOnce registers the LKMenuTarget class exactly once; lkErr keeps any error.
var (
	lkOnce sync.Once
	lkCls  objc.Class
	lkErr  error
)

// newCocoaStatusUI returns a statusUI backed by a Cocoa NSStatusItem.
func newCocoaStatusUI() (statusUI, error) {
	lkOnce.Do(func() {
		if lkErr = loadAppKit(); lkErr != nil {
			return
		}
		lkCls, lkErr = objc.RegisterClass("LKMenuTarget", objc.GetClass("NSObject"), nil, nil, []objc.MethodDef{{
			Cmd: selClick,
			Fn: func(self objc.ID, cmd objc.SEL, sender objc.ID) {
				tag := objc.Send[int](sender, selTag)
				if u := activeCocoaUI; u != nil && u.onClick != nil {
					go u.onClick(tag)
				}
			},
		}})
	})
	if lkErr != nil {
		return nil, lkErr
	}
	return &cocoaStatusUI{}, nil
}

// Run builds the status item and its menu and enters the Cocoa event loop.
func (u *cocoaStatusUI) Run(ctx context.Context, icon []byte, titles []string, onClick func(int)) error {
	app := objc.ID(clsApp).Send(selSharedApp)
	app.Send(selSetPolicy, 1)
	item := objc.ID(clsBar).Send(selSysBar).Send(selItemLen, float64(-1)).Send(selRetain)
	button := item.Send(selButton)
	if len(icon) > 0 {
		data := objc.ID(clsData).Send(selDataBytes, unsafe.Pointer(&icon[0]), len(icon))
		img := objc.ID(clsImg).Send(selAlloc).Send(selInitData, data)
		img.Send(selSetTemplate, true)
		button.Send(selSetImage, img)
	} else {
		button.Send(selSetTitle, nsString("lionkey"))
	}
	menu := objc.ID(clsMenu).Send(selAlloc).Send(selInit)
	menu.Send(selAutoEn, false)
	target := objc.ID(lkCls).Send(selAlloc).Send(selInit).Send(selRetain)
	for i, title := range titles {
		mi := objc.ID(clsItem).Send(selAlloc).Send(selInitTitle, nsString(title), selClick, nsString(""))
		mi.Send(selSetTarget, target)
		mi.Send(selSetTag, i)
		menu.Send(selAddItem, mi)
	}
	menu.Send(selAddItem, objc.ID(clsItem).Send(selSepItem))
	st := objc.ID(clsItem).Send(selAlloc).Send(selInitTitle, nsString("…"), objc.SEL(0), nsString(""))
	st.Send(selSetEnable, false)
	u.mu.Lock()
	u.onClick = onClick
	u.statusItem = st
	activeCocoaUI = u
	pending := u.pending
	u.mu.Unlock()
	menu.Send(selAddItem, st)
	menu.Send(selAddItem, objc.ID(clsItem).Send(selSepItem))
	quit := objc.ID(clsItem).Send(selAlloc).Send(selInitTitle, nsString("結束"), selTerminate, nsString(""))
	quit.Send(selSetTarget, app)
	menu.Send(selAddItem, quit)
	item.Send(selSetMenu, menu)
	if pending != "" {
		st.Send(selSetTitle, nsString(pending))
	}
	go func() {
		<-ctx.Done()
		app.Send(selPerfMain, selTerminate, objc.ID(0), false)
	}()
	app.Send(selRun)
	return nil
}

// SetStatus updates the disabled status menu item's title on the main thread.
func (u *cocoaStatusUI) SetStatus(text string) {
	u.mu.Lock()
	item := u.statusItem
	if item == 0 {
		u.pending = text
	}
	u.mu.Unlock()
	if item == 0 {
		return
	}
	// Called from a goroutine: keep one OS thread for the autorelease pool's lifetime.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	pool := objc.ID(clsPool).Send(selAlloc).Send(selInit)
	item.Send(selPerfMain, selSetTitle, nsString(text), false)
	pool.Send(selDrain)
}

// nsString returns an NSString created from a Go string.
func nsString(s string) objc.ID { return objc.ID(clsStr).Send(selUTF8, s) }
