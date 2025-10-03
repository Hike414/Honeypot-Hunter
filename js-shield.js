// Honeypot-Hunter JavaScript Shield
// Neuters common fingerprinting vectors used by honeypots

(function() {
    'use strict';
    
    // Store original functions
    const originalRTCPeerConnection = window.RTCPeerConnection;
    const originalRTCIceCandidate = window.RTCIceCandidate;
    const originalRTCSessionDescription = window.RTCSessionDescription;
    const originalHTMLCanvasElement = HTMLCanvasElement.prototype;
    const originalCanvasToDataURL = HTMLCanvasElement.prototype.toDataURL;
    const originalCanvasToBlob = HTMLCanvasElement.prototype.toBlob;
    const originalGetImageData = CanvasRenderingContext2D.prototype.getImageData;
    const originalWebGL = window.WebGLRenderingContext;
    const originalWebGL2 = window.WebGL2RenderingContext;
    
    // Override WebRTC
    if (typeof RTCPeerConnection !== 'undefined') {
        window.RTCPeerConnection = function(config) {
            console.log('[Honeypot-Hunter] WebRTC RTCPeerConnection blocked');
            return {
                close: function() {},
                createOffer: function() { return Promise.reject(new Error('WebRTC blocked')); },
                createAnswer: function() { return Promise.reject(new Error('WebRTC blocked')); },
                setLocalDescription: function() { return Promise.reject(new Error('WebRTC blocked')); },
                setRemoteDescription: function() { return Promise.reject(new Error('WebRTC blocked')); },
                addIceCandidate: function() { return Promise.reject(new Error('WebRTC blocked')); },
                createDataChannel: function() { return null; }
            };
        };
        
        // Also block RTCIceCandidate and RTCSessionDescription
        if (typeof RTCIceCandidate !== 'undefined') {
            window.RTCIceCandidate = function(candidateInitDict) {
                console.log('[Honeypot-Hunter] RTCIceCandidate blocked');
                return null;
            };
        }
        
        if (typeof RTCSessionDescription !== 'undefined') {
            window.RTCSessionDescription = function(descriptionInitDict) {
                console.log('[Honeypot-Hunter] RTCSessionDescription blocked');
                return null;
            };
        }
    }
    
    // Override Canvas fingerprinting
    if (typeof HTMLCanvasElement !== 'undefined') {
        // Override toDataURL
        HTMLCanvasElement.prototype.toDataURL = function(type, quality) {
            console.log('[Honeypot-Hunter] Canvas toDataURL blocked');
            return 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==';
        };
        
        // Override toBlob
        HTMLCanvasElement.prototype.toBlob = function(callback, type, quality) {
            console.log('[Honeypot-Hunter] Canvas toBlob blocked');
            if (callback) {
                callback(null);
            }
        };
        
        // Override getContext to block WebGL
        HTMLCanvasElement.prototype.getContext = function(contextType, contextAttributes) {
            if (contextType && contextType.toLowerCase().includes('webgl')) {
                console.log('[Honeypot-Hunter] WebGL context blocked');
                return null;
            }
            
            // For 2D context, return a neutered version
            if (contextType && contextType.toLowerCase() === '2d') {
                const ctx = originalHTMLCanvasElement.getContext.call(this, contextType, contextAttributes);
                if (ctx && ctx.getImageData) {
                    ctx.getImageData = function(sx, sy, sw, sh) {
                        console.log('[Honeypot-Hunter] Canvas getImageData blocked');
                        return null;
                    };
                }
                return ctx;
            }
            
            return originalHTMLCanvasElement.getContext.call(this, contextType, contextAttributes);
        };
    }
    
    // Override CanvasRenderingContext2D getImageData
    if (typeof CanvasRenderingContext2D !== 'undefined') {
        CanvasRenderingContext2D.prototype.getImageData = function(sx, sy, sw, sh) {
            console.log('[Honeypot-Hunter] Canvas getImageData blocked');
            return null;
        };
    }
    
    // Override font enumeration
    if (typeof document !== 'undefined' && typeof document.fonts !== 'undefined') {
        const originalCheck = document.fonts.check;
        const originalLoad = document.fonts.load;
        
        document.fonts.check = function(font, text) {
            console.log('[Honeypot-Hunter] Font check blocked');
            return false;
        };
        
        document.fonts.load = function(font, text) {
            console.log('[Honeypot-Hunter] Font load blocked');
            return Promise.reject(new Error('Font loading blocked'));
        };
        
        // Override FontFace
        if (typeof FontFace !== 'undefined') {
            window.FontFace = function(family, source, descriptors) {
                console.log('[Honeypot-Hunter] FontFace blocked');
                return {
                    family: family,
                    source: source,
                    status: 'error',
                    loaded: Promise.reject(new Error('FontFace blocked'))
                };
            };
        }
    }
    
    // Block WebGL
    if (typeof WebGLRenderingContext !== 'undefined') {
        window.WebGLRenderingContext = function() {
            console.log('[Honeypot-Hunter] WebGLRenderingContext blocked');
            return null;
        };
    }
    
    if (typeof WebGL2RenderingContext !== 'undefined') {
        window.WebGL2RenderingContext = function() {
            console.log('[Honeypot-Hunter] WebGL2RenderingContext blocked');
            return null;
        };
    }
    
    // Block AudioContext fingerprinting
    if (typeof AudioContext !== 'undefined' || typeof webkitAudioContext !== 'undefined') {
        const AudioContextConstructor = window.AudioContext || window.webkitAudioContext;
        if (AudioContextConstructor) {
            window.AudioContext = window.webkitAudioContext = function(contextOptions) {
                console.log('[Honeypot-Hunter] AudioContext blocked');
                return {
                    createAnalyser: function() { return null; },
                    createOscillator: function() { return null; },
                    createGain: function() { return null; },
                    createScriptProcessor: function() { return null; },
                    destination: {},
                    currentTime: 0,
                    sampleRate: 44100,
                    state: 'suspended',
                    suspend: function() { return Promise.resolve(); },
                    close: function() { return Promise.resolve(); }
                };
            };
        }
    }
    
    // Block Battery API
    if (typeof navigator !== 'undefined' && typeof navigator.getBattery !== 'undefined') {
        navigator.getBattery = function() {
            console.log('[Honeypot-Hunter] Battery API blocked');
            return Promise.resolve({
                charging: true,
                chargingTime: 0,
                dischargingTime: Infinity,
                level: 1.0,
                onchargingchange: null,
                onchargingtimechange: null,
                ondischargingtimechange: null,
                onlevelchange: null
            });
        };
    }
    
    // Block Network Information API
    if (typeof navigator !== 'undefined' && typeof navigator.connection !== 'undefined') {
        navigator.connection = {
            effectiveType: '4g',
            type: 'wifi',
            downlink: 10,
            rtt: 50,
            saveData: false,
            onchange: null
        };
    }
    
    // Block Device Memory API
    if (typeof navigator !== 'undefined') {
        navigator.deviceMemory = 8;
        navigator.hardwareConcurrency = 4;
    }
    
    // Block Geolocation API
    if (typeof navigator !== 'undefined' && typeof navigator.geolocation !== 'undefined') {
        navigator.geolocation.getCurrentPosition = function(success, error, options) {
            console.log('[Honeypot-Hunter] Geolocation blocked');
            if (error) {
                error(new PositionError(POSITION_UNAVAILABLE, 'Geolocation blocked'));
            }
        };
        
        navigator.geolocation.watchPosition = function(success, error, options) {
            console.log('[Honeypot-Hunter] Geolocation watch blocked');
            return 0;
        };
    }
    
    console.log('[Honeypot-Hunter] JavaScript Shield loaded successfully');
    console.log('[Honeypot-Hunter] All fingerprinting vectors neutered');
})();