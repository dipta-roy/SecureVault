document.addEventListener('DOMContentLoaded', () => {
    // 1. Scroll reveal animation
    const fadeElements = document.querySelectorAll('.fade-in');

    const checkVisibility = () => {
        const triggerBottom = window.innerHeight * 0.85;

        fadeElements.forEach(element => {
            const elementTop = element.getBoundingClientRect().top;
            if (elementTop < triggerBottom) {
                element.classList.add('visible');
            }
        });
    };

    checkVisibility();
    window.addEventListener('scroll', checkVisibility);

    // 2. Cryptographic Password Generator
    const generatedPasswordInput = document.getElementById('generatedPassword');
    const copyPasswordBtn = document.getElementById('copyPasswordBtn');
    const passLengthInput = document.getElementById('passLength');
    const passLengthVal = document.getElementById('passLengthVal');
    const chkUppercase = document.getElementById('chkUppercase');
    const chkLowercase = document.getElementById('chkLowercase');
    const chkNumbers = document.getElementById('chkNumbers');
    const chkSymbols = document.getElementById('chkSymbols');
    const generateBtn = document.getElementById('generateBtn');

    if (passLengthInput && passLengthVal) {
        passLengthInput.addEventListener('input', (e) => {
            passLengthVal.textContent = e.target.value;
        });
    }

    const generatePassword = () => {
        const length = parseInt(passLengthInput ? passLengthInput.value : 18);
        let charset = '';
        if (chkUppercase && chkUppercase.checked) charset += 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
        if (chkLowercase && chkLowercase.checked) charset += 'abcdefghijklmnopqrstuvwxyz';
        if (chkNumbers && chkNumbers.checked) charset += '0123456789';
        if (chkSymbols && chkSymbols.checked) charset += '!@#$%^&*()_+-=[]{}|;:,.<>?';

        if (!charset) {
            alert('Please select at least one character set!');
            return;
        }

        const randomValues = new Uint32Array(length);
        window.crypto.getRandomValues(randomValues);

        let result = '';
        for (let i = 0; i < length; i++) {
            result += charset[randomValues[i] % charset.length];
        }

        if (generatedPasswordInput) {
            generatedPasswordInput.value = result;
        }
    };

    if (generateBtn) {
        generateBtn.addEventListener('click', generatePassword);
        // Initial auto-generation
        generatePassword();
    }

    if (copyPasswordBtn && generatedPasswordInput) {
        copyPasswordBtn.addEventListener('click', () => {
            if (!generatedPasswordInput.value) return;
            navigator.clipboard.writeText(generatedPasswordInput.value).then(() => {
                const origHTML = copyPasswordBtn.innerHTML;
                copyPasswordBtn.innerHTML = '<i class="fas fa-check" style="color: #10b981;"></i>';
                setTimeout(() => {
                    copyPasswordBtn.innerHTML = origHTML;
                }, 2000);
            }).catch(err => {
                console.error('Clipboard copy failed:', err);
            });
        });
    }

    // 3. Real-time Entropy & Password Evaluator
    const testPasswordInput = document.getElementById('testPassword');
    const togglePassVisibility = document.getElementById('togglePassVisibility');
    const strengthBar = document.getElementById('strengthBar');
    const strengthLabel = document.getElementById('strengthLabel');
    const entropyBits = document.getElementById('entropyBits');
    const securityTips = document.getElementById('securityTips');

    if (togglePassVisibility && testPasswordInput) {
        togglePassVisibility.addEventListener('click', () => {
            const isPass = testPasswordInput.type === 'password';
            testPasswordInput.type = isPass ? 'text' : 'password';
            togglePassVisibility.querySelector('i').className = isPass ? 'fas fa-eye-slash' : 'fas fa-eye';
        });
    }

    const evaluatePassword = (password) => {
        if (!password) {
            if (strengthBar) {
                strengthBar.style.width = '0%';
                strengthBar.style.backgroundColor = 'transparent';
            }
            if (strengthLabel) strengthLabel.innerHTML = 'Strength: <strong>Empty</strong>';
            if (entropyBits) entropyBits.textContent = '0.0 bits entropy';
            if (securityTips) securityTips.innerHTML = '<i class="fas fa-info-circle"></i> Type a password to see instant entropy and vulnerability analysis.';
            return;
        }

        let poolSize = 0;
        if (/[a-z]/.test(password)) poolSize += 26;
        if (/[A-Z]/.test(password)) poolSize += 26;
        if (/[0-9]/.test(password)) poolSize += 10;
        if (/[^a-zA-Z0-9]/.test(password)) poolSize += 32;

        const entropy = password.length * (poolSize > 0 ? Math.log2(poolSize) : 0);

        let category = '';
        let barWidth = 0;
        let color = '#ef4444';

        if (entropy < 30) {
            category = 'Weak';
            barWidth = Math.max(10, (entropy / 128) * 100);
            color = '#ef4444';
        } else if (entropy < 60) {
            category = 'Moderate';
            barWidth = (entropy / 128) * 100;
            color = '#f59e0b';
        } else if (entropy < 90) {
            category = 'Strong';
            barWidth = (entropy / 128) * 100;
            color = '#10b981';
        } else {
            category = 'Ultra Secure';
            barWidth = 100;
            color = '#8b5cf6';
        }

        if (strengthBar) {
            strengthBar.style.width = `${Math.min(barWidth, 100)}%`;
            strengthBar.style.backgroundColor = color;
        }

        if (strengthLabel) {
            strengthLabel.innerHTML = `Strength: <strong style="color: ${color}">${category}</strong>`;
        }

        if (entropyBits) {
            entropyBits.textContent = `${entropy.toFixed(1)} bits entropy`;
        }

        let tips = [];
        if (password.length < 12) tips.push('Consider using at least 12–16 characters.');
        if (!/[A-Z]/.test(password)) tips.push('Add uppercase letters.');
        if (!/[0-9]/.test(password)) tips.push('Add numbers.');
        if (!/[^a-zA-Z0-9]/.test(password)) tips.push('Add special characters (!@#$).');
        if (/(.)\1{2,}/.test(password)) tips.push('Avoid repeating consecutive characters.');

        if (securityTips) {
            if (tips.length > 0) {
                securityTips.innerHTML = `<i class="fas fa-exclamation-triangle" style="color: ${color}"></i> ${tips.join(' ')}`;
            } else {
                securityTips.innerHTML = `<i class="fas fa-check-circle" style="color: #10b981"></i> Excellent password! High entropy with diverse character sets.`;
            }
        }
    };

    if (testPasswordInput) {
        testPasswordInput.addEventListener('input', (e) => {
            evaluatePassword(e.target.value);
        });
    }

    // 4. FAQ Accordion
    const faqQuestions = document.querySelectorAll('.faq-question');
    faqQuestions.forEach(btn => {
        btn.addEventListener('click', () => {
            const item = btn.parentElement;
            const isActive = item.classList.contains('active');

            document.querySelectorAll('.faq-item').forEach(el => el.classList.remove('active'));

            if (!isActive) {
                item.classList.add('active');
            }
        });
    });

    // 5. Image Lightbox Modal
    const lightboxModal = document.getElementById('imageLightbox');
    const lightboxImg = document.getElementById('lightboxImg');
    const lightboxCaption = document.getElementById('lightboxCaption');
    const lightboxClose = document.querySelector('.lightbox-close');

    const zoomableWrappers = document.querySelectorAll('.img-wrapper.zoomable');
    zoomableWrappers.forEach(wrapper => {
        wrapper.addEventListener('click', () => {
            const img = wrapper.querySelector('img');
            const cardCaption = wrapper.parentElement.querySelector('.card-caption h3');
            if (img && lightboxModal && lightboxImg) {
                lightboxImg.src = img.src;
                lightboxCaption.textContent = cardCaption ? cardCaption.textContent : img.alt;
                lightboxModal.classList.add('active');
            }
        });
    });

    if (lightboxClose && lightboxModal) {
        lightboxClose.addEventListener('click', () => {
            lightboxModal.classList.remove('active');
        });
        lightboxModal.addEventListener('click', (e) => {
            if (e.target === lightboxModal) {
                lightboxModal.classList.remove('active');
            }
        });
    }
});
