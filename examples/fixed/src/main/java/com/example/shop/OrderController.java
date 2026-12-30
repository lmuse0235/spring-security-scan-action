package com.example.shop;

import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/orders")
public class OrderController {

    private final OrderRepository orderRepository;

    public OrderController(OrderRepository orderRepository) {
        this.orderRepository = orderRepository;
    }

    @PreAuthorize("isAuthenticated()")
    @GetMapping("/{id}")
    public Order get(@PathVariable Long id, Authentication authentication) {
        return orderRepository.findByIdAndOwner(id, authentication.getName()).orElseThrow();
    }

    @PreAuthorize("hasRole('ADMIN')")
    @DeleteMapping("/{id}")
    public void delete(@PathVariable Long id) {
        orderRepository.deleteById(id);
    }

    @PreAuthorize("isAuthenticated()")
    @PostMapping("/{orderId}/cancel")
    public void cancel(@PathVariable Long orderId, Authentication authentication) {
        Order order = orderRepository.findByIdAndOwner(orderId, authentication.getName()).orElseThrow();
        order.cancel();
        orderRepository.save(order);
    }
}
