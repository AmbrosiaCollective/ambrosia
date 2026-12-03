// Authored analysis-only dependency. These PE fixtures are never executed.
extern "C" int FixtureMayFail(int value) {
    return value * 3 + 1;
}

// Supplies the referenced personality symbol so the fixture can be linked.
// This is not an implementation of Windows exception dispatch.
extern "C" int __CxxFrameHandler3(void*, void*, void*, void*) {
    return 0;
}

extern "C" int FixtureSupportEntry(void*, unsigned, void*) {
    return 1;
}
