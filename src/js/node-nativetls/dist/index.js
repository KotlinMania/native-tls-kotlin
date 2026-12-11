    const candidates = [
        './build/Release/nativetls_native.node',
'./build/Debug/nativetls_native.node',
    ];
    let loaded = null;
    let lastErr = null;
    for (const candidate of candidates) {
        try {
            loaded = require(candidate);
            break;
        } catch (err) {
            lastErr = err;
        }
    }
    if (!loaded) {
        throw new Error('Could not load nativetls_native addon: ' + (lastErr ? lastErr.message : 'not found'));
    }
    module.exports = loaded;
