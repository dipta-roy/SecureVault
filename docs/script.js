document.addEventListener('DOMContentLoaded', () => {
    // Scroll reveal animation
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

    // Initial check
    checkVisibility();

    // Check on scroll
    window.addEventListener('scroll', checkVisibility);

    // Mockup button interaction
    const mockupBtn = document.querySelector('.mockup-btn');
    if(mockupBtn) {
        mockupBtn.addEventListener('click', function() {
            const icon = this.querySelector('i');
            icon.className = 'fas fa-spinner fa-spin';
            this.innerHTML = '';
            this.appendChild(icon);
            this.appendChild(document.createTextNode(' Authenticating...'));
            
            setTimeout(() => {
                icon.className = 'fas fa-check-circle';
                icon.style.color = '#10b981';
                this.innerHTML = '';
                this.appendChild(icon);
                this.appendChild(document.createTextNode(' Vault Unlocked'));
                this.style.background = 'rgba(16, 185, 129, 0.2)';
                this.style.borderColor = 'rgba(16, 185, 129, 0.4)';
                
                // Reset after 3 seconds
                setTimeout(() => {
                    icon.className = 'fas fa-fingerprint';
                    icon.style.color = '';
                    this.innerHTML = '';
                    this.appendChild(icon);
                    this.appendChild(document.createTextNode(' Unlock Vault'));
                    this.style.background = '';
                    this.style.borderColor = '';
                }, 3000);
            }, 1500);
        });
    }
});
